# Find a call across a fleet

Use this page to find one call when many sipnab instances see parts of it. The center
can hold the calls that failed, find the other half of a call on another member, and
ask the members for a call that it does not hold.

**Words on this page.** A *member* is one running sipnab. The *center* is the sipnab
that the members report to. A *call record* is what sipnab knows about one ended
call: who called whom, the result, and the quality. It holds phone numbers, so it
needs a key on the member and its own token to read.

## Try it on one machine

This goes on from [Try it on one machine](fleet-center.md#try-it-on-one-machine) for the
center. Leave the center running, and stop the member with Ctrl-C. In its terminal, make
a key for the waiting records, tell the member to send the calls that failed, and make a
token that may read them:

```bash
# Run all of these, in order.
sipnab fleet keygen --out spool.key
printf '%s\n' 'spool_key_file = "spool.key"' 'call_push = "exceptions"' >> member.toml
(umask 077; sipnab --mint-token --token-scope full --token-audience fleet --token-id caller \
  --api-signing-key-file center.signing --api-token-ttl 2592000 > full.token)
sed 's/reader.token/full.token/' center.toml > calls.toml
```

Start the member again with the same command as before. After about 20 seconds, ask the
center from the third terminal:

```bash
sipnab fleet calls --center calls.toml
```

```text
Call records: 4
received_at                     member  selected_by  call_id
2026-12-28T14:35:03.144040097Z  edge-a  failed       unavail-4e5f60@192.0.2.50
2026-12-28T14:35:03.144040097Z  edge-a  failed       notfound-1b2c3d@203.0.113.30
2026-12-28T14:35:03.144040097Z  edge-a  failed       decline-7c6d5e@198.51.100.30
2026-12-28T14:35:03.144040097Z  edge-a  failed       busy-3a2b1c@192.0.2.30
```

The sample has five calls. The fifth one went well, so the member did not send it. To
read one record, add its Call-ID:

```bash
sipnab fleet calls --center calls.toml --call-id busy-3a2b1c@192.0.2.30 --json \
  | jq -c '.calls[0] | {member, selected_by, state: .call.state, code: .call.final_status_code}'
```

```text
{"member":"edge-a","selected_by":"failed","state":"Failed","code":486}
```

## Push call records to the center

**Purpose.** A member can send the center one record for each call that
ended badly, so the center holds the calls an operator asks about without
anyone opening a session on the member. The record's `call` is the member's
own answer to `GET /v1/dialogs/{call_id}`, built by the same code, so the
center and the member cannot disagree about a call. The record leaves out
only the capture's identity, which the REST API stamps on each answer.

The outputs below come from a run on 2026-11-10 on one host, with a
development build after 0.5.243: a center on `127.0.0.1:18444` and `edge-a`
reading a capture file that holds one call that got a `486` and one call
that the callee answered and that then ended.

**Before you start.**

- **A center that takes call records.** Upgrade the center to this release
  first. An older center refuses a call record with `400`, and the member
  moves that delivery to `failed/` in its spool.
- **A fleet member that already reports heartbeats**, as
  [Make an instance a fleet member](fleet-center.md#step-3-make-an-instance-a-fleet-member) sets up.
- **A key file on the member**, apart from every other key. Call records
  hold numbers and URIs. While they wait for the center they are on the
  member's disk only in sealed files, under this key.
- **Other systems.** Nothing changes on OpenSIPS, Kamailio, Homer or any HEP
  collector. The member uses the connection to the center that its
  heartbeats already use.
- **Room at the center.** The center keeps the records in one sealed file
  beside its store, `<store>.intake`, for `--retention-hours`. It holds at
  most `--intake-high-water-mib` there (default 64 MiB), and at most a
  quarter of that of one member. Past either bound it answers the member
  `503` with `Retry-After` and keeps taking heartbeats, and the member keeps
  the records and sends them again; no member's records push out those of
  other members, and the center removes no record it acknowledged for room.
  `intake` in `GET /v1/fleet/members` shows `high_water_bytes`, and counts
  the batches and the records the bound refused in `refused_batches` and
  `refused_records`. A center without the history store refuses call
  records and rollups with `422`: it could not keep them. A center with the
  history store moves them from there into files it keeps for days, as
  [Keep call history at the center](fleet-history.md#keep-call-history-at-the-center) shows,
  at most `--history-max-gib` of them when you set it. A call record whose
  line is over 256 KiB (`MAX_CALL_LINE_BYTES`) is not sent, and `left_out`
  counts it.

**Steps.**

1. **[member]** Create the spool key. The file gets mode `0600`:

   ```bash
   sipnab fleet keygen --out /etc/sipnab/fleet/spool.key
   ```

   ```text
   spool.key: key id 0728832701dd1d86
   ```

2. **[member]** Name the key in the member's configuration and restart the
   member. With a spool key and no `call_push`, the member pushes
   `exceptions`:

   ```toml
   [fleet]
   spool_key_file = "/etc/sipnab/fleet/spool.key"
   call_push = "exceptions"
   exception_max_per_sec = 10
   ```

   - `call_push = "exceptions"` sends a call that ended on a final error
     response, or whose media diagnosis found one-way audio, no media, a
     NAT mismatch, an asymmetry between the two directions, late media or
     any other finding. The record says which in `selected_by`.
   - `call_push = "all"` sends every ended call. `call_push = "none"` sends
     none.
   - `exception_max_per_sec` (default 10, `DEFAULT_EXCEPTION_MAX_PER_SEC`;
     at most 10000, `MAX_EXCEPTION_MAX_PER_SEC`) caps the exceptions. The
     member keeps the unused allowance of at most 10 seconds
     (`CAP_BURST_SECS`), counts every call the cap refused, and does not
     send that call later. `all` is not capped.

   The member's start line names the rule:

   ```text
   INFO sipnab::app::fleet_member: fleet member reporting to https://127.0.0.1:18444/ every 5 s, spool '/var/lib/sipnab/fleet-spool', call records: exceptions, rollups: every 60 s
   ```

The member looks at its dialogs every 5 seconds. It sends a call once the
call has ended and has stood unchanged for 5 seconds, so the record is the
answer the call settled on. When a call changes after the member sent it,
such as one whose `BYE` arrives late, the member sends it again as it then
stands. One delivery holds at most 500 records (`MAX_DELIVERY_RECORDS`) and
2 MiB (`MAX_DELIVERY_BYTES`). The member deletes a delivery when the center
acknowledges it.

From 0.5.302 on, when the member stops, on `SIGTERM`, `Ctrl-C` or the end
of its input, it does not wait for calls to settle. It writes the calls that have ended, its
open rollup interval and a last heartbeat to the spool, and tries once to
deliver the spool, for at most 5 seconds (`FINAL_FLUSH`). What the center did
not acknowledge by then stays in the spool, and the next start sends it. A
call still in progress at the stop has no record. Release 0.5.301 writes
nothing at the stop: it loses the calls that had not settled and the open
rollup interval.

**Verify.**

- **[center]** `GET /v1/fleet/members` counts what the center stored and
  what the member says it did. `verified.call_records` is the center's own
  count for the member. `self_reported.calls` is the member's: `selected`
  calls passed the rule and the cap, `dropped_by_cap` did not pass the cap,
  `left_out` were too large for a delivery or over 256 KiB, and the member wrote `spooled`
  of them for delivery:

  ```text
  "intake": {"bytes": 944, "call_records": 1, "high_water_bytes": 67108864, "refused_batches": 0, "refused_records": 0, "removed": 0}
  "verified": {"call_records": 1, "duplicates": 0, "heartbeats": 3, "peer": "127.0.0.1", "received_at": "2026-11-10T15:44:12Z"}
  "calls": {"dropped_by_cap": 0, "left_out": 0, "selected": 1, "spooled": 1}
  ```

  The capture held two ended calls. The member sent the one that got a `486`.
  `verified` has `duplicates` from 0.5.303.

- **[center]** The intake is a sealed file. Its first four bytes are `SNFS`:

  ```bash
  head -c 4 /var/lib/sipnab/center.store.intake; echo
  ```

  ```text
  SNFS
  ```

- **[member]** After the center acknowledged a delivery, the spool holds no
  file that ends in `.sealed`.

**What it covers and what it does not.**

- A record the center acknowledged is on the center's disk before the
  acknowledgment, and survives a `kill -9` of the center. It stays there
  until the center files it into its history store, or for
  `--retention-hours` when no filing takes it. When the center's clock was
  set back, a record can stay longer: until each record before it has gone.
  The center counts
  a record that the member sends again as a duplicate and does not store it
  twice, also after a restart.
- A member keeps no database. A call the rule did not select, or one the
  cap refused, is at the center only as a count.
- The summary of a call measured over three checked-in captures is 583,
  1,283 and 2,592 bytes of JSON. Raw SIP, RTCP and rtpengine control
  messages are not in the record.
- From 0.5.302 on, when the spool is past `[fleet] spool_max_files`,
  heartbeats go first, then rollups. A delivery of call records goes only
  when the spool holds nothing else, logged at ERROR. Release 0.5.301 drops
  the oldest file first, call records like heartbeats.
- A record's `sent_at` and its `call` are the member's claim. The member's
  name comes from its token, which the center verified.
- Beside `call`, a record carries `keys`: the identifiers that can tie the
  call to its other legs on other members. They are the `Session-ID` UUIDs,
  the values of the `[sip] xcid_headers`, the `P-Charging-Vector`
  `icid-value` and `related-icid`, the SDP origins and the INVITE Via
  branches, with the times of the first and last message and the first
  message's addresses. Each list holds at most 16 values (`MAX_KEY_VALUES`)
  of at most 256 bytes (`MAX_KEY_BYTES`). The member leaves a longer value
  out whole and counts it in `left_out`. A member writes U+FFFD in place of
  each control character in a value. The center refuses a record over
  either bound, or with a control character in a value, with `400`.
  `GET /v1/fleet/calls` returns `keys` with the
  record. A record from a member of release 0.5.299 or earlier has no
  `keys`, and a center of those releases ignores them.

**Troubleshoot.**

- **`needs [fleet] spool_key_file`.** `call_push` asks for records and the
  member has no key to seal them under. The run stops at its start. Create
  the key and name it, as in steps 1 and 2:

  ```text
  [fleet] call_push "all" needs [fleet] spool_key_file: call records wait on disk only in sealed files. Create a key with `sipnab fleet keygen --out FILE`
  ```

- **`can be read or written by other users`**, naming the spool key file.
  The member does not report until you run `chmod 600` on the file and
  restart it. The capture goes on.
- **`sealed layer:`, then a file name, in the member's log.** A delivery in
  the spool did not open: something changed the file, or the spool key is
  not the one that sealed it. The member moves it to `failed/` and never
  sends it. Restore the key that sealed the file to send it, or delete the
  file.
- **`verified.call_records` stays at 0.** Check the member's start line. It
  says `call records: none` when the member has no spool key or `call_push`
  is `none`. Under `exceptions`, a capture with no failed or degraded call
  sends nothing.
- **`dropped_by_cap` grows.** The member sees more exceptions than
  `exception_max_per_sec` lets through. Raise the cap, or read the calls on
  the member, which still holds them in memory.
- **The center logs `waited past --retention-hours`.** The filings into the
  history store failed for that long, and the center removed records it had
  acknowledged. Fix the cause the filing warnings name, and raise
  `--retention-hours` while you do.
- **The center logs that it refused a batch of a member.** The member
  holds a quarter of `--intake-high-water-mib`, or the intake is full. The
  member sends the batch again after the next filing. Raise
  `--intake-high-water-mib`, or lower the member's cap or
  `--calls-flush-secs`.

## Follow a call to its other legs on other members

**Purpose.** A call through an SBC on one member and a PBX on another is two
dialogs with two Call-IDs. When one member pushes a failed or degraded leg,
the center finds the other legs among the call records it holds, by the
identifiers each record carries in `keys`, and names the strategy that
joined each leg.

### Before you start following a call

- The members push call records (see
  [Push call records to the center](#push-call-records-to-the-center)), from
  a release after 0.5.299: an older member's record carries no `keys`.
- The center's build has the history store (`fleet-store`).
- A token of scope `full` for the center, in the center file's `token_file`:
  the answer names calls.

### Steps to follow a call

1. **[operator]** Ask the center for the legs of the call the SBC pushed:

   ```bash
   sipnab fleet correlated --center center.toml --member sbc --call-id a-leg@sbc
   ```

   ```text
   Legs of a-leg@sbc on sbc: 1 leg(s)
   member  call_id    strategy    score  selected_by
   pbx     b-leg@pbx  session_id  100    failed
   ```

   `--json` prints the center's answer. `GET /v1/fleet/correlated?member=sbc&call_id=a-leg%40sbc`
   returns the same answer, with `window_secs` optional.

2. **[operator]** Read the strategy. The names and scores are those of
   `GET /v1/dialogs/{call_id}/correlated` on one member. The first
   strategy that matches names the leg:

   | Strategy | Score | Joins when the two records share |
   |---|---|---|
   | `session_id` | 100 | an [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) `Session-ID` UUID |
   | `x_call_id` | 100 | a configured header that names the other leg's Call-ID |
   | `charging_vector_related_icid` | 95 | a `related-icid` equal to the other's `icid-value` |
   | `sdp_origin` | 90 | an SDP origin, by the rule below |
   | `charging_vector_icid` | 85 | an `icid-value` |
   | `via_branch` | 80 | a Via branch, by the rule below |

   Each strategy has one fixed score. It says how strong the identifier
   is, not how likely this pair is one call: the center weighs no other
   evidence, such as the numbers in To and From.

### Verify the legs

- The PBX's leg appears with the strategy that joined it. Another call on
  the PBX at the same instant, with no identifier in common, does not.
- `keyed` counts the records compared: from 0.5.302 on, those that share
  a value with the call, and in 0.5.301 every keyed record in the window. `unkeyed` counts records in the searched span that carry no keys.

### What following a call covers and what it does not

- From 0.5.302 on, the center searches by the call's own time. Release
  0.5.301 searches records received `window_secs` (default 3600, 60 to
  86400) on each side of the source's record, and misses a leg delivered
  later. From 0.5.302 on, it reads records received
  from 600 seconds before the call's first message to 300 seconds plus
  `window_secs` after its last. It also reads records received
  `window_secs` on each side of the source's own receipt, for a member that
  pushes calls from a capture file or a replay, whose times are older than
  their receipt. `searched` in the answer lists the spans it read: one when
  they meet. `window_secs` is how late a leg's record may arrive: default
  86400, 60 to 604800. A leg's first and last message must
  come within 300 seconds (`MAX_CLOCK_SKEW_SECS`) of the source's, on the
  members' clocks.
- A shared SDP origin joins two legs only when they overlap in time, no
  two records on one hop carry it, and, from 0.5.302 on, no member flagged
  it reused. A member
  flags an origin when two of its own calls on one hop at one time carry it
  (`reused_sdp_origins` in the record's `keys`). The center holds only the
  records members pushed, so it cannot see that reuse itself.
- From 0.5.302 on, a Via branch joins only when it starts with the [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) cookie `z9hG4bK`
  and has at least eight more characters (`MIN_BRANCH_TAIL`). No member may have flagged it,
  and the center must not see it reused: on two records of one hop, or on two records more than
  300 seconds apart. A member flags a branch it saw that way among its own
  calls (`reused_via_branches`). Each member's own correlation applies the
  same cookie and length rule. Release 0.5.301 joins by any shared branch.
- From 0.5.302 on, `members_waiting` lists the members whose newest heartbeat reports call
  records waiting in their spool (`fleet_report.waiting_call_batches`).
  The leg you look for may not have reached the center yet. Ask again
  after they deliver. `total_waiting` counts them all; the list holds at
  most 100 (`MAX_WAITING`).
- From 0.5.302 on, the center reads only the records that share a value
  with the call, and records without keys. Release 0.5.301 decodes every
  record in its window. Each file holds a key index for each row group.
  A row group that cannot hold a value of the call is not read, and the
  call's JSON is never read. `keyed` counts the records compared.
  Measured on 1,000,000 records of 2,000 members over two hours, in an
  optimized build: 0.5.300 decoded all of them in 22.3 s; 0.5.302 read 71 of
  4,543 row groups in 98 ms.
- The center never joins legs by timing alone, and the OpenSIPS
  topology-hiding strategies stay on the member that holds the secret.
- The center joins only the legs it holds: it does not find a leg its member
  did not push, such as a good call under `call_push = "exceptions"`.
  [Drill into a call the center does not hold](#drill-into-a-call-the-center-does-not-hold)
  asks the members for it.
- An answer lists at most 100 legs (`MAX_LEGS`); `total_matched` counts all.

### Troubleshoot following a call

- **`answered 404`.** The center holds no record of that Call-ID from that
  member. Check the member id and the Call-ID with `GET /v1/fleet/calls`.
- **`answered 401`.** The center file's token is not of scope `full`.
- **`the call's record carries no keys`.** A member of release 0.5.299 or
  earlier pushed it. Upgrade the member.
- **`incomplete:`.** The center could not read a file of call records.
  [Verify the history store](fleet-store.md#verify-the-history-store) names it.

## Drill into a call the center does not hold

**Purpose.** The center holds the calls its members pushed: under
`call_push = "exceptions"` that is the failed and degraded ones. For any
other call, a drill-down asks the members: each answers from the dialogs it
holds in memory and, where you turn it on, from the capture files it
writes. Available from 0.5.303.

### Before you start a drill-down

- Each member to pull runs its REST API with a signing key
  (`--api-signing-key-file`), over TLS when the center reaches it across a
  network: the drill route refuses every request on a member that checks no
  credentials.
- The center reaches each member's REST API port.
- A token of scope `full` for the center, minted with the center's key and
  `--token-audience fleet`, in the center file's `token_file`: the answer
  holds calls. A token with `--token-members` drills into those members only,
  and the center answers `403` when it names another.

### Steps to drill into a call

1. **[member]** Name the URL the center pulls from, in the member's
   configuration file, and restart the member:

   ```toml
   [fleet]
   advertise_url = "https://edge-a.example.net:8443"
   ```

   The URL travels in each heartbeat, and the center pulls only while it
   matches the URL the operator pins in step 3. It is `https://`.

2. **[member]** Mint the center's drill token with the member's own API
   signing key:

   ```bash
   sipnab --mint-token --token-scope fleet-drill --token-id center \
     --api-signing-key-file /etc/sipnab/api.key --api-token-ttl 2592000 > edge-a.token
   ```

   A `fleet-drill` token reaches `GET /v1/fleet/drill` and nothing else, and
   no other scope reaches that route: not `full`, `actions` or `admin`.

3. **[center]** Put the token in the center's drill-token directory as
   `<member>.token`, mode 0600, and the member's URL, one line, as
   `<member>.url`, writable by this user only. Start the center with it:

   ```bash
   sipnab fleet serve --listen 0.0.0.0:8444 --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/store.key --signing-key-file /etc/sipnab/center.signing \
     --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key \
     --drill-token-dir /etc/sipnab/drill \
     --drill-ca-file /etc/sipnab/members-ca.pem
   ```

   The center pulls only the URL in `<member>.url`, never the member's own
   claim: a member whose heartbeat advertises another URL is not pulled.
   The center refuses a URL that resolves to a link-local, unspecified or
   multicast address or to a cloud metadata service, and to loopback unless
   `--drill-allow-loopback`. It connects only to an address it checked. It
   sends only a `fleet-drill` token that expires within 31 days, so mint
   it with `--api-token-ttl 2678400` or less. A member without both files
   is not pulled. `--drill-ca-file` names the CA of the members'
   certificates when it is not in the host's bundle.

4. **[operator]** Ask for a call in a window of at most a day:

   ```bash
   sipnab fleet dialogs --center center.toml --call-id a-leg@sbc \
     --from 2026-12-19T10:00:00Z --to 2026-12-19T11:00:00Z
   ```

   ```text
   Drill-down 2026-12-19T10:00:00Z to 2026-12-19T11:00:00Z: 3 member(s) asked, 2 answered, 0 aged out, 1 unreachable, 0 pending, 0 timed out; 1 dialog(s) found
   sbc: answered
     CALL-ID    SOURCE  STATE   NOTE
     a-leg@sbc  memory  Failed  -
   pbx: answered
   dark: unreachable (the center holds no fleet-drill token for it: /etc/sipnab/drill/dark.token is missing)
   partial: a member did not answer whole; see each member above
   ```

   `--filter` takes a filter expression in place of, or beside, `--call-id`.
   `--member` (repeatable) asks only the members named. `--json` prints the
   center's answer. `GET /v1/fleet/dialogs` with `call_id`, `from` and `to`
   returns the same answer, with `filter`, `member` (comma-separated) and
   `limit` optional.

### Ask a member the center cannot reach

The center cannot pull a member behind NAT, or one that serves no REST
API. From 0.5.303 such a member can check in at the center instead and
answer on its own connection:

```toml
[fleet]
answer_asks = true
```

The member then holds `GET /v1/fleet/asks?wait=25` open at the center with
its `fleet-report` token, and checks in again after each answer. A
drill-down asks it through the center when the center pins no URL or token
for it:

- The center queues the question for the member and hands it out on the
  member's next check-in, at once when one is open.
- The member answers from memory and, with `drill_history`, from its
  capture files, by `POST /v1/fleet/answers`.
- The drill-down waits `wait_secs` for the answer (default
  `--drill-timeout-secs`, at most `--ask-ttl-secs`). A member not answered
  by then is `pending`, and the answer carries a `drill_id`.
- Collect the rest with `sipnab fleet dialogs --center center.toml
  --drill-id <ID>`, or `GET /v1/fleet/dialogs?drill_id=<ID>`, with the same
  token. Only the token that asked collects.
- A member that has not answered `--ask-ttl-secs` after the ask (default
  120) is `timed_out`.

`GET /v1/fleet/members` gives such a member the `reach` `relayed`, and
`checks_in: true`, while it checks in.

The check-in answer is a JSON object, `{"asks": [<ask>, <ask>]}`. Each ask holds
`id`, `kind` (`drill`), `question` (`call_id`, `filter`, `from`, `to` and
`limit`) and `expires_at`. A member reads the asks of a kind it knows and
ignores every other field and kind. An answer is `{"kind": "drill", "id":
<ask id>, "answer": <the member's drill answer>}`, or `"refused": <why>` in
place of `answer`.

### Answer from capture files too

A member answers from memory while it holds the dialog. To answer for calls
it no longer holds, it reads the capture files it writes:

```toml
[fleet]
drill_history = true
history_hours = 24
drill_max_mib = 64
```

The run must write its capture with `-O FILE` and `--split`. Then:

- A drill-down whose window starts before what memory holds reads the files
  of the `-O` base whose packets overlap the window, oldest first, until
  it has read `drill_max_mib` of them.
- The answer marks a call found in a file `capture_files`. The member
  rebuilds its answer from the file, so it carries `unfilled: ["media"]` when the files hold no
  RTP of it, as a signaling-only capture filter leaves them.
- The member deletes every file of the `-O` base last written more than
  `history_hours` ago, whichever run wrote it, and never the newest.
  `--split-keep` deletes only files the running process created.

The capture files hold signaling in clear on the member's disk.

### Verify a drill-down

- The answer lists each member asked with `answered`, `aged_out`,
  `unreachable`, `pending` or `timed_out`, and an `unreachable` or
  `timed_out` member says why.
- `GET /v1/fleet/members` gives each member a `reach`: `direct` after a pull
  answered, `relayed` when the center has no URL or token for it and it
  checks in for asks, `unreachable` when it is silent, has no URL or token
  file and does not check in, or the last pull failed, and `untried` before
  any pull. `self_reported.drill` holds its URL and since when it holds
  calls (`holds`).
- `GET /v1/fleet/audit`, with a token of scope `admin` minted with
  `--token-audience fleet`, lists each
  drill-down: when, the token id that asked, the address, the question and the
  members asked. The center writes the record, sealed under the store key,
  before it asks any member, and keeps it `--audit-retention-days` (default
  365).

### What a drill-down covers and what it does not

- `partial` is true when a member is unreachable, `pending`, `timed_out` or
  answered with `complete: false`. `sipnab fleet dialogs` exits 1 then, and
  prints the `--drill-id` to collect a `pending` member with. A member's answer
  is incomplete when the window starts before what it holds, its dialog
  store refused dialogs at `--limit`, more dialogs matched than `limit`
  (default 20, `DEFAULT_LIMIT`; at most 100, `MAX_LIMIT`), the byte cap or
  the 15-second read deadline cut the files, the member could not read a
  file, or the member cut the answer to fit 4 MiB (`MAX_ANSWER_BYTES`).
- `aged_out` means the member found nothing and the window ends before
  anything it holds, in memory or in capture files. It is an answer, not a
  gap.
- One drill-down asks at most `--drill-max-members` members (default 50,
  `DEFAULT_MAX_MEMBERS`), at most 8 at once (`MAX_PULLS_AT_ONCE`), and ends
  within `--drill-timeout-secs` (default 20, `DEFAULT_DRILL_TIMEOUT_SECS`):
  a member not reached by then is `unreachable`. The center runs at most 4
  drill-downs at once (`MAX_DRILLS_AT_ONCE`), one per token, and answers
  `429` past that. When an asker hangs up, no further pull starts, and the
  drill-down keeps its place until the pulls under way end, so the center
  runs at most 32 pulls at once in all (`MAX_PULLS_IN_ALL`). Without `member`, the center asks every member it holds.
- A question names a window of at most a day (`MAX_WINDOW_SECS`), a Call-ID
  of at most 512 characters (`MAX_CALL_ID_CHARS`) and a filter of at most
  2048 characters (`MAX_FILTER_CHARS`).
- The center reads at most 16 KiB of a member's answer head
  (`MAX_HEAD_BYTES`), the member's 4 MiB answer plus 64 KiB of slack
  (`MAX_PULL_BYTES`), and 4096 bytes of a `<member>.url` file
  (`MAX_URL_FILE_BYTES`). It keeps at most 300 characters of a member's
  error (`MAX_ERROR_CHARS`). One drill-down answer carries at most 7 MiB of
  the members' dialogs (`MAX_DIALOGS_BYTES`); past that the center leaves a
  member's dialogs out, its answer says so, and the drill-down is `partial`.
- `GET /v1/fleet/audit` lists `limit` drill-downs, default 100 and at most
  1000 (`MAX_AUDIT_ROWS`), and the center keeps each for
  `--audit-retention-days` (default 365,
  `DEFAULT_AUDIT_RETENTION_DAYS`).
- `[fleet] advertise_url` holds at most 2048 bytes
  (`MAX_ADVERTISE_URL_BYTES`). `[fleet] history_hours` is 1 to 168
  (default 24, `DEFAULT_HISTORY_HOURS`; at most `MAX_HISTORY_HOURS`), and
  `[fleet] drill_max_mib` is 1 to 4096 (default 64, `DEFAULT_MAX_MIB`; at
  most `MAX_MAX_MIB`).
- A member behind NAT, that the center cannot reach, is `unreachable`
  unless it checks in for asks (`answer_asks`).
- Relayed asks: at most 8 wait for one member (`MAX_ASKS_PER_MEMBER`), and
  a member past that is `unreachable`. An ask lives `--ask-ttl-secs`
  (default 120, `DEFAULT_ASK_TTL_SECS`; at most 600, `MAX_ASK_TTL_SECS`). A
  member holds a check-in open `wait` seconds (25, `DEFAULT_ASK_WAIT_SECS`;
  the center takes at most 60, `MAX_ASK_WAIT_SECS`), and at most 2 at once
  (`MAX_CHECK_INS_PER_MEMBER`); it reads at most 256 KiB of asks
  (`MAX_ASKS_BYTES`). A member counts as checking in for 75 seconds after
  its last check-in ended. The center keeps at most 64 drill-downs with
  relayed asks for collection (`MAX_KEPT_DRILLS`), each for twice
  `--ask-ttl-secs`; past that it forgets the oldest.
- The center holds every pulled member's drill token: whoever holds the
  center's disk reads those members' recent calls until the tokens expire.
- A member with `answer_asks` answers every drill-down its center relays,
  with no token of its own key: whoever holds a `full` token at the center
  reads its recent calls. Turn it on only for a center trusted that far.

### Troubleshoot a drill-down

- **`the center pins no URL for it`.** Put the member's URL in
  `<member>.url` in `--drill-token-dir`.
- **The member advertises another URL than the one the center pins.** The member's
  `advertise_url` changed. Check the change, then update `<member>.url`.
- **`the center holds no fleet-drill token for it`.** Put `<member>.token` in
  `--drill-token-dir`.
- **`its drill route answered 401`.** The token was not minted with that
  member's API signing key, or is not of scope `fleet-drill`.
- **`its drill route answered 403`.** The member checks no credentials.
  Start it with `--api-signing-key-file`.
- **`the center could not write the audit record of this drill-down, so it asked no member`.**
  The center answered `503`: it could not write the audit
  record, so it asked no member. Check the disk beside `--store`.

## Next

- [Keep call history at the center](fleet-history.md#keep-call-history-at-the-center)
- [Watch the traffic of a fleet](fleet-traffic.md)
