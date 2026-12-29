# Keep the history of a fleet

Use this page to look back: which calls failed last week, or which version a member ran
before the trouble began. A center keeps what its members send. The page says for how
long, how to ask for it, and what it needs on the disk. Members send heartbeats and
traffic numbers by themselves, and calls when you
[turn that on](fleet-calls.md#push-call-records-to-the-center).

**Words on this page.** A *member* is one running sipnab. The *center* is the sipnab
that the members report to. The *store* is the file and the directory in which the
center keeps what its members sent. *Filing* means that it moves new records there,
once a minute.

| The center keeps | For | Change it with |
|---|---|---|
| Call records | 90 days | `--calls-retention-days` |
| Traffic numbers (rollups) | 15 days | `--rollups-retention-days` |
| Heartbeats | 72 hours | `--retention-hours` |

## Try it on one machine

This goes on from [Try it on one machine](fleet-center.md#try-it-on-one-machine) for the
center. From the third terminal, ask when the center heard the member:

```bash
sipnab fleet history --center center.toml --member edge-a
```

```text
Heartbeats of edge-a: 4
received_at           stream                            seq  sent_at               peer
2026-12-28T14:34:44Z  49f6bb993c77fb983703fd14d4d8a44e  5    2026-12-28T14:34:43Z  127.0.0.1
2026-12-28T14:34:14Z  49f6bb993c77fb983703fd14d4d8a44e  4    2026-12-28T14:34:13Z  127.0.0.1
2026-12-28T14:33:47Z  49f6bb993c77fb983703fd14d4d8a44e  2    2026-12-28T14:33:43Z  127.0.0.1
2026-12-28T14:33:15Z  49f6bb993c77fb983703fd14d4d8a44e  1    2026-12-28T14:33:14Z  127.0.0.1
```

`seq` counts everything that the member sends. The missing `3` is no loss: that message
was a rollup, not a heartbeat.

## Keep call history at the center

**Purpose.** A center with the history store keeps the call records its
members push for `--calls-retention-days` (default 90), and answers
`GET /v1/fleet/calls`: the calls of one member, of a time window, or the call
with one Call-ID. Without it, a record stays in the intake for
`--retention-hours` and no route reads it.

The center files the records into Parquet files under a directory beside its
store, `<store>.parquet`. It seals each file with the store key before the
file reaches the disk, so no call record is on the center's disk in clear.

The outputs below come from a run on 2026-11-11 on one host, with a
development build after 0.5.247: a center on `127.0.0.1:18447` over HTTP on
loopback, with `--calls-flush-secs 5`, and two call records sent by hand as
member `edge-a`. The commands name files as a deployment would, and the log
lines show file names without the run's directory. A second run, on
2026-11-12 with a development build after 0.5.249, gave the lines that
changed in that build: the history store's start line, the `history` object
of the members report (one call record and two heartbeats filed), and the
answer for a changed file. The answer of step 3 shows `files_not_read` as
that build answers it. The `WARN` line of a build without the history store
is the text such a build logs. The test suite starts such a center in each
build without the history store and compares its log line and its `501`
answer with this page.

**Before you start.**

- **A build with the history store.** `sipnab --version` lists `fleet-store`
  among its features. The gnu tarballs, the `.deb` and `.rpm` packages that
  are not `-noaudio`, the macOS builds and the container image have it. The
  static musl tarballs and the `-noaudio` packages do not: the Parquet
  library is larger than the room the static binary has under its size
  limit. A center from one of those says so when it starts, and the route
  answers `501`:

  ```text
  WARN sipnab::app::fleet_center: fleet center: this build has no history store (cargo feature fleet-store): it refuses call records and rollups with 422, keeps no heartbeat history, and GET /v1/fleet/calls and GET /v1/fleet/members/{id}/history answer 501. The gnu tarballs, the .deb and .rpm packages that are not -noaudio, the macOS builds and the container image have the history store; the static musl tarballs and the -noaudio packages do not
  ```

- **A center that takes call records, and members that push them**, as
  [Push call records to the center](fleet-calls.md#push-call-records-to-the-center) sets
  up. The member needs no change for the history store.
- **The store key and its backup**, as
  [Encrypt the center's store](fleet-store.md#encrypt-the-centers-store) describes. The
  center seals the history files under the same key. Without the key no one reads
  them.
- **A token that reads calls.** `GET /v1/fleet/calls` needs scope `full`. A
  call record holds the numbers and addresses of a call, so an `inventory`
  token does not read it.
- **Room on the center's disk.** The center compresses the files with zstd.
  In a run of the tests on 2026-12-18, 800 call records of about 0.8 kB each
  made one file of 30,091 bytes. Without compression, as releases 0.5.249 to
  0.5.253 wrote them, the same records made 661,446 bytes. See [Upgrade a center to
  compressed history files](fleet-store.md#upgrade-a-center-to-compressed-history-files)
  for what the compression gives on other rows.
- **Other systems.** Nothing changes on OpenSIPS, Kamailio, Homer or any HEP
  collector. A backup of the center now includes the directory
  `<store>.parquet`.

**Steps.**

1. **[center]** Start the center with the retention you want. Both flags are
   optional:

   ```bash
   sipnab fleet serve --listen 127.0.0.1:8444 --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey \
     --signing-key-file /etc/sipnab/center.signing \
     --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key \
     --calls-retention-days 90 --calls-flush-secs 60
   ```

   ```text
   INFO sipnab::app::fleet_center: fleet center history store 'center.store.parquet': call records are kept 90 day(s), rollups 15 day(s), heartbeats 72 hour(s)
   ```

   - `--calls-retention-days` takes 1 to 548. The center removes the days
     past it at start and every minute. A day is the UTC day on which the
     center received the records.
   - `--calls-flush-secs` takes 1 to 3600. It is the time between two
     filings of the intake. The center also files when it starts and when it
     stops on a signal.
   - `--history-max-gib` bounds the store's size; `0`, the default, sets
     no bound. Past it the center removes whole days, oldest first, and logs
     each. It never removes today's files: when they alone are over the
     bound it files nothing more, and the members wait once the intake is
     full.

2. **[center]** Mint a token that reads calls:

   ```bash
   sipnab --mint-token --token-scope full --token-audience fleet --token-id fleet-ops \
     --api-signing-key-file /etc/sipnab/center.signing --api-token-ttl 86400
   ```

3. **[controller]** Ask for calls. With no parameter the answer is the newest
   100 records:

   ```bash
   curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $OPS_TOKEN" \
     'https://127.0.0.1:8444/v1/fleet/calls?member=edge-a&call_id=busy-1%40192.0.2.10' | jq .
   ```

   ```json
   {
     "calls": [
       {
         "call": {
           "call_id": "busy-1@192.0.2.10",
           "final_status": 486,
           "from": "sip:+12025550101@example.com",
           "state": "failed",
           "to": "sip:+12025550102@example.com"
         },
         "member": "edge-a",
         "received_at": "2026-11-11T23:54:37.489276093Z",
         "selected_by": "failed",
         "sent_at": "2026-11-11T23:54:37Z",
         "seq": 1,
         "stream": "edge-a-manual"
       }
     ],
     "complete": true,
     "count": 1,
     "files_not_read": 0,
     "files_read": 1,
     "more": false,
     "refused": []
   }
   ```

   The parameters, each optional:

   | Parameter | Meaning |
   |---|---|
   | `member` | Records of this member only. |
   | `from` | Records the center received at this [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) time or later. |
   | `to` | Records the center received before this RFC 3339 time. |
   | `call_id` | The record of the call with this Call-ID. Percent-encode `@` as `%40`. |
   | `limit` | The most records to return, 1 to 1000 (`MAX_LIMIT`). Default 100. The newest come first. |
   | `versions` | `newest` (default) or `all`. From 0.5.303 on; a 0.5.302 center refuses it with `400`. |

   A member pushes a call again when it changes after its push, and a member
   that restarts and reads the same input again pushes its calls again. The
   center keeps every record it accepted. From 0.5.303 on, the answer holds
   by default the newest record the center received of each member, Call-ID
   and start of the call, so a call counts once and `limit` counts calls.
   A later call that uses the same Call-ID counts as another call. `versions=all`
   returns every record, newest first, which is what release 0.5.302 always
   does.

   `more` is `true` when the limit cut the answer, and `next` is then the
   `cursor` of the next page. From 0.5.303 on, a later page does not answer a
   call of an earlier one again. To know that, the center reads the earlier
   pages' files again, so `versions=all` pages faster through a long history.

   A record is in the answer from the moment the
   center acknowledges it, before the center files it.

   One question opens at most 4,096 files (`MAX_FILES_PER_QUESTION`), those
   with the latest records first. When a question rules in more, the answer
   holds what those files gave, `complete` is `false`, and `files_not_read`
   counts the files left. The center writes one file for each filing and
   day, which holds every member's records of that filing: 1,440 files a day
   at the default `--calls-flush-secs 60`, whatever the number of members.
   From 0.5.303 on, two days after a day ends, the center compacts its files
   into files of about 16 MiB each ([The files of the history store](#the-files-of-the-history-store)),
   so the last two days take up to 2,880 of the 4,096 files and each earlier
   day a few. Release 0.5.302 keeps every file, so one question there
   reaches about 2.8 days. When a question still rules in more, reach further
   back:

   - Give `from` and `to`. They rule files out by the day in the path and
     the times in the name, so the center answers a window of up to 2.8
     days whole, anywhere in the retention. Ask for a longer time one
     window at a time.
   - Or start the center with a longer `--calls-flush-secs`. At `600` one
     question reaches 28 days (4,096 times 10 minutes). Records then wait up
     to that long in the intake before the center files them; a question
     reads the waiting records too.

   `member` does not rule a file out: the center opens each file of the
   window and reads only the part that can hold that member's records.

**Verify.**

- **[controller]** `GET /v1/fleet/members` reports what the history store
  did since the center started. After one filing of one call record and one
  of two heartbeats:

  ```bash
  curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $READER_TOKEN" \
    https://127.0.0.1:8444/v1/fleet/members | jq -c '.history, .intake'
  ```

  ```json
  {"available":true,"failed_filings":0,"files_written":1,"heartbeat_files_written":1,"heartbeats_filed":2,"heartbeats_removed":0,"heartbeats_waiting":0,"members_restored":0,"retention_days":90,"rollups_retention_days":15,"rows_filed":1}
  {"bytes":0,"call_records":0,"high_water_bytes":67108864,"refused_batches":0,"refused_records":0,"removed":0}
  ```

  `files_written` and `rows_filed` count call records. The `heartbeat`
  fields and `members_restored` are those of
  [Keep heartbeat history at the center](#keep-heartbeat-history-at-the-center).

- **[center]** The center logs each filing:

  ```text
  INFO sipnab::app::fleet_center: fleet center: filed 2 call record(s) and rollup(s) in 1 file(s) of the history store; 0 were in it already
  ```

- **[center]** The files are under class and day: one file for each filing,
  which holds the records of every member. Each name holds the first and the
  last receive time in the file, in milliseconds, and `h` with 16 hex digits
  that tell the file's records from any other records of the same times:

  ```bash
  cd /var/lib/sipnab && find center.store.parquet -type f
  ```

  ```text
  center.store.parquet/calls/date=2026-11-11/1794355201000-1794355203000-he7b857d7ce5986b7.sealed
  ```

- **[center]** The center sealed each file. Its first four bytes are `SNFS`, not the
  `PAR1` of a Parquet file in clear:

  ```bash
  head -c 4 center.store.parquet/calls/date=2026-11-11/*.sealed; echo
  ```

  ```text
  SNFS
  ```

  The directories have mode `0700` and the files mode `0600`.

**Troubleshoot.**

- **`401` on `GET /v1/fleet/calls`.** The token's scope is not `full`. An
  `inventory`, `metrics` or `fleet-report` token does not read call records.
  Mint a `full` token, as
  [step 2 of the setup](fleet-center.md#step-2-mint-a-token-for-each-member-and-for-each-reader) does.
- **`400` with a `detail`.** The detail names the parameter and what it
  accepts:

  ```text
  {"detail":"limit must be a number from 1 to 1000","status":400,"title":"Bad Request","type":"https://sipnab.com/problems/bad-request"}
  {"detail":"\"membr\" is not a parameter of this route; it takes member, from, to, call_id, limit, cursor and versions","status":400,"title":"Bad Request","type":"https://sipnab.com/problems/bad-request"}
  ```

  `versions` is a parameter from 0.5.303. A 0.5.302 center does not list it.

- **`501` and `this build has no history store`.** The center runs a build
  without the history store. Install a build that has it, as
  **Before you start** lists, and start the center on the same store. The
  center files the records still in the intake at that start.
- **`"complete": false` and a `refused` list.** The center could not read a
  file the question needed. The answer holds the records of the other files.
  Each entry names the file under `<store>.parquet` and the reason:

  ```json
  {
    "calls": [],
    "complete": false,
    "count": 0,
    "files_not_read": 0,
    "files_read": 0,
    "more": false,
    "refused": [
      {
        "file": "calls/date=2026-11-11/1794355201000-1794355203000-he7b857d7ce5986b7.sealed",
        "reason": "sealed layer: the file has a record 2 that did not authenticate (the file was modified, or its records were moved)"
      }
    ]
  }
  ```

  In 0.5.249 and 0.5.250 the reason started with a second copy of the path.

  - `did not authenticate`, `was truncated` or `was cut at its end`: the file
    changed after the center wrote it. Restore the file from a backup, or
    move it out of the directory. The records in it are then not answered.
  - `was written under key id <id>, which is not loaded`: the file is under
    an earlier store key. Start the center with that key in
    `--store-old-key-file`.
  - `was written as '<path>' and is not at that path`: someone moved or
    renamed the file. Move it back to the path the message gives.
- **`"complete": false` and `files_not_read` above 0.** The question ruled
  in more than the 4,096 files one question opens. Ask again with `member`,
  `from` and `to`, for a part of the time at a time. From 0.5.303 on, the
  center compacts days that ended two days ago or earlier, a few files each;
  release 0.5.302 does not.
- **The center logs `the call records and rollups were not filed and stay in the
  intake`.** The line ends with the cause: a directory the center cannot
  write, a full disk, or a file of the same day that it cannot read. The
  records wait in the intake, and the center tries again after
  `--calls-flush-secs`. `failed_filings` in `GET /v1/fleet/members` counts
  the tries that failed. Fix the cause before the intake reaches
  `--intake-high-water-mib`: past that the center answers members `503`
  for call records and rollups, which wait on the members. The center
  removes a record still not filed after `--retention-hours`, and logs that
  at ERROR.
- **The center logs `past --calls-retention-days <n> and not removed`.** The
  line names a file in an expired day that the center did not write, or one
  the system refused to remove. The center leaves such a file and its
  directory. Remove it by hand.
- **The center logs `compaction of the history store:`, from 0.5.303 on.** The line names
  the day directory or file and the cause, most often a full disk or a
  directory the center cannot write. The day's files stay as they were and
  answer as before; the center tries again in the next pass. A plan named
  with `its compacted file is not there; the plan was removed` hid nothing,
  and the center removed it. A plan named with `not a plan this build reads`
  hides nothing, so the next pass compacts its day again; the center names
  it each pass until you remove it by hand.
- **What the history store cannot show.** A whole file that someone deleted
  leaves no trace in the store, as for the store file itself. An answer does
  not include records the intake dropped at its size limit before a filing.

## Keep heartbeat history at the center

**Purpose.** A center with the history store keeps every heartbeat it
accepts, not only the newest of each member. `GET
/v1/fleet/members/{id}/history` answers one member's heartbeats: when the
center heard the member, from which address, and what the member's inventory
said at that time. The same rows rebuild the member list for a center that
starts without its store file: the center lists a member that was silent
before the stop as silent after the start, and still counts a record the
member sends again as a duplicate.

The center files the heartbeats into Parquet files under
`<store>.parquet/members`, sealed with the store key as the call records
are. It keeps them for `--retention-hours`.

The outputs below come from a run on 2026-11-12 on one host, with a
development build after 0.5.249: a center on `127.0.0.1:18449` over HTTP on
loopback, with `--calls-flush-secs 5`, and two heartbeats and one call record
sent by hand as member `edge-a`. The commands name files as a deployment
would.

**Before you start.**

- **A build with the history store**, as
  [Keep call history at the center](#keep-call-history-at-the-center) lists:
  `sipnab --version` shows `fleet-store`. The static musl tarballs and the
  `-noaudio` packages do not have it. A center from one of those keeps each
  member's newest heartbeat in its store file, as before, and answers `501`
  on the history route.
- **A center and members that send heartbeats**, as
  [Run a fleet center](fleet-center.md) sets up. The member needs no
  change.
- **The store key and its backup.** The center seals the heartbeat files
  under the store key. Without the key no one reads them.
- **A token that reads members.** The route needs scope `inventory`, the
  scope of `GET /v1/fleet/members`. `full`, `actions` and `admin` reach it
  too. A `fleet-report` token does not.
- **Room on the center's disk, and files.** The center writes one file for
  each filing, which holds the heartbeats of every member: at the default
  `--calls-flush-secs 60` that is 1,440 files a day for 1 member and for
  2,000 ([The files of the history store](#the-files-of-the-history-store)).
  In a run of the tests on 2026-11-13 (a debug build, load average about
  30), 2,000 members with one heartbeat of about 300 bytes each made one
  file of 79,189 bytes in 202 ms, and 1,440 such filings, 24 hours, made
  113,491,120 bytes. Releases 0.5.251 to 0.5.253 wrote the same rows
  without compression as 887,745,307 bytes. In a release build on
  2026-11-14 (aarch64, 14 cores, load average about 10), one member's
  newest 1,000 heartbeats came from 1,001 such files in 226 to 230 ms. In
  a release build on 2026-11-15 (load average 23 to 31), the center rebuilt
  the member list without a store file from all 1,440 files in 1.95 to
  1.99 s, and answered `503` meanwhile
  ([The files of the history store](#the-files-of-the-history-store) has
  the parts of those times). The center answers members while it
  writes a file.
  Heartbeats that wait for a filing are in the store file, and at most
  64 MiB of them wait (`MAX_WAITING_BYTES`).
- **Other systems.** Nothing changes on a member, on OpenSIPS, Kamailio,
  Homer or any HEP collector. A backup of the center includes the directory
  `<store>.parquet`.

**Steps.**

1. **[center]** Start the center as before. No flag turns the heartbeat
   history on: a build with the history store keeps it. Two flags you may
   already set govern it:

   ```bash
   sipnab fleet serve --listen 127.0.0.1:8444 --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey \
     --signing-key-file /etc/sipnab/center.signing \
     --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key \
     --retention-hours 72 --calls-flush-secs 60
   ```

   ```text
   INFO sipnab::app::fleet_center: fleet center history store 'center.store.parquet': call records are kept 90 day(s), rollups 15 day(s), heartbeats 72 hour(s)
   ```

   - `--retention-hours` is how long the center keeps heartbeats. The center removes
     a UTC day of heartbeats once every hour of that day is past the
     retention, at start and every minute.
   - `--calls-flush-secs` is the time between two filings, of call records
     and of heartbeats. The center also files when it starts and when it
     stops on a signal.

2. **[controller]** Ask for a member's heartbeats with the token that reads
   the member list. With no parameter the answer is the newest 100:

   ```bash
   curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $READER_TOKEN" \
     'https://127.0.0.1:8444/v1/fleet/members/edge-a/history?limit=1' | jq .
   ```

   ```json
   {
     "complete": true,
     "count": 1,
     "files_not_read": 0,
     "files_read": 1,
     "heartbeats": [
       {
         "member": "edge-a",
         "self_reported": {
           "calls": null,
           "heartbeat_secs": 5,
           "inventory": {
             "node_name": "edge-a",
             "version": "0.5.249"
           },
           "sent_at": "2026-11-12T20:59:10Z",
           "seq": 2,
           "stream": "edge-a-manual"
         },
         "verified": {
           "call_records": 0,
           "heartbeats": 2,
           "peer": "127.0.0.1",
           "received_at": "2026-11-12T20:59:10Z"
         }
       }
     ],
     "member": "edge-a",
     "more": true,
     "refused": []
   }
   ```

   A row has the fields of the member's row in `GET /v1/fleet/members`:
   `verified` is what the center saw, `self_reported` is what the member
   said. `verified.heartbeats` counts the member's heartbeats up to this
   one. The parameters, each optional:

   | Parameter | Meaning |
   |---|---|
   | `from` | Heartbeats the center received at this RFC 3339 time or later. |
   | `to` | Heartbeats the center received before this RFC 3339 time. |
   | `limit` | The most heartbeats to return, 1 to 1000. Default 100. The newest come first. |

   A heartbeat is in the answer from the moment the center acknowledges it.
   A member the center has no heartbeat of has an empty answer with status
   `200`. One question opens at most 4,096 files, as for call records: the
   last two days take up to 2,880 at the default `--calls-flush-secs 60`.
   From 0.5.303 on, the center compacts each earlier day into a few, so one
   question reaches the default `--retention-hours 72`. In 0.5.302 it reaches
   about 2.8 days, and `from` and `to` reach the oldest hours. One answer holds at most
   1,000 heartbeats (`limit`), which for one member at one heartbeat a
   minute is 16.7 hours.

**Verify.**

- **[controller]** `GET /v1/fleet/members` reports the filings since the
  center started:

  ```bash
  curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $READER_TOKEN" \
    https://127.0.0.1:8444/v1/fleet/members | jq -c .history
  ```

  ```json
  {"available":true,"failed_filings":0,"files_written":1,"heartbeat_files_written":1,"heartbeats_filed":2,"heartbeats_removed":0,"heartbeats_waiting":0,"members_restored":0,"retention_days":90,"rollups_retention_days":15,"rows_filed":1}
  ```

  `heartbeats_waiting` counts the heartbeats not yet in a file,
  `heartbeats_removed` those that left before a filing, and `members_restored` the
  members the last start took from the history store.

- **[center]** The files are under class `members` and day: one file for
  each filing, which holds the heartbeats of every member. The names are
  spelled as those of call record files:

  ```bash
  cd /var/lib/sipnab && find center.store.parquet/members -type f
  ```

  ```text
  center.store.parquet/members/date=2026-11-11/1794355201000-1794355203000-he7b857d7ce5986b7.sealed
  ```

- **[center]** To see the rebuild on a test center, stop the center, move
  its store file away and start it. In the run, the member had also sent
  one call record after its last heartbeat:

  ```text
  INFO sipnab::app::fleet_center: fleet center: 1 member(s) the store file held nothing of, or an older heartbeat of, were taken from the history store
  WARN sipnab::app::fleet_center: fleet member 'edge-a' is silent: no heartbeat for 8 s, more than 1 of its 5 s intervals
  ```

  `GET /v1/fleet/members` then lists the member with 2 heartbeats, at
  position 3 of its stream (past the call record) and silent, and
  `history.members_restored` is `1`.

**Troubleshoot.**

- **`401`.** The token's scope does not read members. Mint an `inventory`
  token, as
  [step 2 of the setup](fleet-center.md#step-2-mint-a-token-for-each-member-and-for-each-reader) does.
- **`400` with a `detail`.** The detail names the parameter, or says the id
  in the path is no member id. This route takes no `member` and no
  `call_id`:

  ```text
  {"detail":"\"call_id\" is not a parameter of this route; it takes from, to, limit and cursor","status":400,"title":"Bad Request","type":"https://sipnab.com/problems/bad-request"}
  ```

- **`501` and `this build has no history store`.** Install a build that has
  it and start the center on the same store. The history starts at that
  start: a build without the store keeps no earlier heartbeat.
- **`"complete": false`.** The center could not read a file (`refused` names
  it and the reason), or the question ruled in more files than one question opens
  (`files_not_read`). The reasons and their fixes are those of
  [Keep call history at the center](#keep-call-history-at-the-center):

  ```json
  {"complete":false,"refused":[{"file":"members/date=2026-11-11/1794355201000-1794355203000-he7b857d7ce5986b7.sealed","reason":"sealed layer: the file has a record 2 that did not authenticate (the file was modified, or its records were moved)"}],"files_read":0,"files_not_read":0,"count":0}
  ```

- **The center logs `the heartbeats were not filed and wait in the store
  file`.** The line ends with the cause: a directory the center cannot
  write, a full disk, or a file of the same day that it cannot read. The
  center tries again after `--calls-flush-secs`, and
  `failed_filings` counts the tries. Past 64 MiB of waiting heartbeats, and
  past `--retention-hours`, the oldest leave before a filing and
  `heartbeats_removed` counts them.
- **The center logs `the member registry was rebuilt from the newest`.** The
  center had no store file, or one older than the history, and more than
  4,096 heartbeat files could hold a member's last heartbeat. The center
  read the newest 4,096, about 2.8 days at `--calls-flush-secs 60`. It lists
  a member that went silent before them when that member sends a heartbeat
  again.
- **The center logs `was not read for the member registry`.** At start, a
  heartbeat file the center read for its member list did not open. The line
  names the file and the reason. The center starts and lists a member from
  an older file or from its store
  file alone. When the store file is also lost, the member returns to the
  list with its next heartbeat.
- **A member is missing after a start without the store file.** The center
  restores a member from heartbeats it filed. Without the store file, a
  member whose last heartbeat is older than `--retention-hours` is not
  listed: the history no longer holds it. The center no longer has the
  heartbeats that still waited in the lost store file.
- **The center logs `past --retention-hours <n> and not removed`.** The line
  names a file in an expired day that the center did not write, or one the
  system refused to remove. Remove it by hand.
- **What the heartbeat history is not.** The store file stays the member
  list's own record in every build: keep it in the backup. The history
  rebuilds what the file lacks; it does not replace it.

## The files of the history store

**Purpose.** Know what the center writes under `<store>.parquet`, how many
files that is, what a person who can list the directory learns without the
store key, and what to do with the files release 0.5.249 wrote.

**The layout.**

```text
<store>.parquet/calls/date=YYYY-MM-DD/<first>-<last>-h<mark>.sealed
<store>.parquet/members/date=YYYY-MM-DD/<first>-<last>-h<mark>.sealed
```

- `calls` holds call records and `members` holds heartbeats. The day is the
  UTC day on which the center received the rows.
- The center writes one file for each filing and day. The file holds the
  rows of every member that the center received since the filing before.
  The number of files does not depend on the number of members: at the
  default `--calls-flush-secs 60` a center writes at most 1,440 files a day
  in each class, for 1 member and for 2,000. A filing with no new rows
  writes no file.
- `<first>` and `<last>` are the earliest and the latest receive time in the
  file, in milliseconds since 1970. `<mark>` is 16 hex digits computed from
  the rows; it keeps two files of the same times apart.
- From 0.5.303 on, two days after a day ends, the center compacts that day's files: it reads
  them in groups of about 16 MiB (`COMPACT_TARGET_BYTES`) and writes each
  group again as one file that holds each row once. A day of 1,440 small
  files becomes a few. A file of 8 MiB or more is not compacted again.
  Compaction runs with retention, once a minute, and reads at most 32 MiB
  of each class at a time (`COMPACT_PASS_BYTES`), newest day first, so a
  large backlog takes several passes. The log line is, for example,
  `compacted 1440 file(s) of call records (<bytes> bytes) into 2`.
- A compaction writes its new file under the hidden name
  `.<name>.compacting`, then a plan `.compact-<name>.list` that names the
  files it replaces, and then renames the new file to `<name>`. A question
  sees either the old files or the new one, never both. The old files stay
  on disk for 10 minutes (`COMPACT_GRACE`) so that a question that listed
  them still reads them; then the center removes them and the plan, and logs
  `removed <n> file(s) of <class> that compacted files replaced`. A center
  that stopped part way finishes or undoes the step when it starts.
- With 90 days of call records and 72 hours of heartbeats at 60 seconds, a
  center holds up to 2,880 call record files of the last two days, and the
  days before them hold a file for about each 16 MiB of rows. Before
  compaction, release 0.5.302 and earlier held up to 129,600 call record
  files and 5,760 heartbeat files.
- An earlier release rolled back to reads compacted files as it reads any
  other file. It does not read plans. When it starts in the 10 minutes before
  the center removes the old files, it opens both and answers each row once.
  Its retention reports the plan as `not a file of the store` and leaves the
  day directory: remove the plan by hand.

**What a file holds.** Inside the seal, each file is one Parquet file, and
zstd at level 1 compresses each of its columns. Releases 0.5.249 to 0.5.253
wrote the files without compression, and this release reads those in place:
see [Upgrade a center to compressed history files](fleet-store.md#upgrade-a-center-to-compressed-history-files).
A call record file has a column `keys`, the record's `keys` or `null`.
Files of release 0.5.299 or earlier have no such column, and this release
reads them as rows without keys. This release knows a column by its name and
skips a column it does not know, so it reads the files a later release writes
with a column added: see [Roll a center back to an earlier
release](fleet-store.md#roll-a-center-back-to-an-earlier-release).
The column `member` is the member's id. The rows are in
order of member and then of receive time. A row group ends where the member
changes once it holds 128 rows, and at 10,000 rows at the latest, and each
row group records its least and its greatest member. A question for one
member opens each file of its window and decodes only the row groups that
can hold that member: in a file with one row for each of 2,000 members, 1
row group of 16.

What follows from that layout:

- A question for one member opens every file of its window, and the center
  unseals each of those files whole before it picks the row group. In the
  row group it reads the receive time, the member and, for a question that
  names a call, the Call-ID of every row, and it builds only the rows the
  question selects: it does not parse the JSON of the other rows.
- One answer holds at most 1,000 rows (`limit`). A member's 24 hours at one
  heartbeat a minute are 1,440 rows: ask twice, with `from` and `to`.
- A center that starts without its store file reads the heartbeat files
  from the newest back, up to 4,096 of them, to rebuild its member list. A
  center that starts with its store file reads one.

**What the reads cost.** Measured on 2026-11-14 in a release build (Cargo
feature set `full`, aarch64, 14 cores, load average about 10) on synthetic
rows: 1,440 heartbeat files, each with one heartbeat of about 300 bytes of
inventory for each of 2,000 members, compressed, 78,860,456 sealed bytes in
the 1,001 files of the first question. Each figure is the range of three
runs.

| What the center did | Time |
|---|---|
| One member's newest 1,000 heartbeats, from 1,001 files (`GET /v1/fleet/members/{id}/history`) | 226 to 230 ms |
| Of that: reading the 1,001 files from disk | 28 to 43 ms |
| Of that: unsealing them | 41 to 42 ms |
| Of that: decoding the one row group of each file that holds the member | 158 to 162 ms |
| The same decoding as releases 0.5.249 to 0.5.254 did it, building all 128 rows of the row group | 586 to 656 ms |

**What a start without the store file costs.** The center rebuilds its
member list from the heartbeat files, newest first, and builds a row only
when it holds no row of that member yet or the row is newer than the one it
holds. Measured on 2026-11-15 in one release build (Cargo feature set
`full`, aarch64, 14 cores, load average 23 to 31) on the same kind of
synthetic store, 1,440 files of 113,477,614 sealed bytes, three runs:

| How the rebuild read the 1,440 files | Rows built | Time |
|---|---|---|
| As this release does it | 2,000, one for each member | 1.95 to 1.99 s |
| As releases 0.5.251 to 0.5.258 did it, in the same binary | 2,880,000, every row | 12.4 to 12.8 s |

The center answers `503` for that time
([What the center answers while it starts](#what-the-center-answers-while-it-starts)).
A start with its store file reads one file.

**Which reads build every row, and what a damaged row does.** The center
seals each file, so a changed file does not open at all. A row whose JSON,
send time or text does not parse can only come from a defect in the release
that wrote the file. A question refuses such a file, and names it under
`refused`, only when it selects that row: a question for another member, for
another call or for a window that does not hold the row gets its answer
from the same file. Releases 0.5.249 to 0.5.254 refused the file for every
question that read the row's row group. The rebuild of the member list at
start refuses a file only for a damaged row it builds: a damaged row older
than the row it holds of that member is not built, and the start takes the
file's other rows. Releases 0.5.251 to 0.5.258 refused the file at start for
such a row too. One read still builds every row of each file it opens and
refuses the file for one such row anywhere in it: the check a filing makes
of the files of the same day that can already hold its rows. Neither read
opens every file of the store. `sipnab fleet verify` does: it builds every
row of every file and reports each file it refuses
([Verify the history store](fleet-store.md#verify-the-history-store)). A member id that is not text, or a column
that the center cannot read, refuses the file for every question that reads
its row group, as before.

**Reading the files with other tools.** No other tool reads a file as it is
on disk: the center seals every file under the store key, and the first
bytes are `SNFS`, not `PAR1`. Read the history through the center, which
answers JSON that `jq`, a spreadsheet import or a script takes:

```bash
curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $OPS_TOKEN" \
  'https://127.0.0.1:8444/v1/fleet/calls?from=2026-11-11T00:00:00Z&to=2026-11-12T00:00:00Z&limit=1000' \
  | jq -c '.calls[] | {member, received_at, call_id: .call.call_id}'
```

sipnab has no command that writes a file's Parquet in clear.

**What the directory shows without the key.** A person who can list the
directory sees the days that have rows, the time of each filing to the
millisecond, and the size of each file, which grows with the rows of that
filing. The names hold no member id, no count and no part of a record. In
release 0.5.249 each member had a directory `member=<id>`, so a listing
showed every member's id and the times at which each member had new records.

**Files that release 0.5.249 wrote.** Releases 0.5.249 and 0.5.250 wrote
call records under `calls/date=YYYY-MM-DD/member=<id>/`, one file for each
member and filing. What this page says of the files of release 0.5.249 is
true of the files of 0.5.250 too. This release writes no file there and does not move or rewrite the
files that are there:

- `GET /v1/fleet/calls` answers their rows together with the rows of the new
  files. A question with `member` opens only that member's old files.
- The retention removes them with their day, and the log line that counts
  the removed files counts them.
- A start after 0.5.249 stopped between a filing and the emptying of its
  intake does not file those records a second time.
- The member ids in those paths stay on disk until the day passes
  `--calls-retention-days`.

**Count the files, and check the inodes.** A center of release 0.5.249 or
0.5.250 with
many members wrote many small files: one for each member with a new call
record in each filing, which for 2,000 such members at 60 seconds is
2,880,000 files a day. A file system holds a fixed number of inodes, and a
center that runs out of them cannot file.

1. **[center]** Count the files of the history store:

   ```bash
   find /var/lib/sipnab/center.store.parquet -type f | wc -l
   ```

   And the files of the 0.5.249 layout among them:

   ```bash
   find /var/lib/sipnab/center.store.parquet/calls -path '*/member=*' -type f | wc -l
   ```

2. **[center]** Read how many inodes the file system has left (`IFree`, and
   `IUse%`):

   ```bash
   df -i /var/lib/sipnab
   ```

3. **[center]** When `IUse%` is near 100, lower the retention so that the
   center removes the oldest days. The center removes the days past the
   retention at start and every minute:

   ```bash
   sipnab fleet serve --listen 127.0.0.1:8444 --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey \
     --signing-key-file /etc/sipnab/center.signing \
     --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key \
     --calls-retention-days 7
   ```

   The center logs a line of this form with the days and files it removed,
   and `df -i` then shows the inodes as free:

   ```text
   INFO sipnab::app::fleet_center: fleet center: 1 day(s) and 2 file(s) of call records past --calls-retention-days 7 were removed
   ```

   The center no longer has the call records of the removed days. To keep
   them, copy the `date=` directories to another file system first. The
   center reads a copied directory again once it is back at its path.

**Troubleshoot.**

- **The center logs `the call records and rollups were not filed and stay in the
  intake` with `No space left on device` while `df -h` shows free space.**
  The file system has no free inode. Do step 3. The records wait in the
  intake, at most `--intake-high-water-mib` of them, and the center files
  them when it can; past that, members keep them.
- **A listing still shows `member=` directories after the upgrade.** They
  are the files of release 0.5.249. The center reads them and removes them
  when their day passes the retention.

## What the center answers while it starts

**Purpose.** Know what a member, a reader and a supervisor get from a center
between the time it binds its port and the time it serves, and what a stop
does in that time.

**Before you start.** Nothing to set: every center does this. Nothing
changes on a member.

**What the center does at start, in order:**

1. It reads its keys, binds `--listen`, and drops to the user it serves as.
2. It installs its SIGTERM and SIGINT handlers.
3. It answers every request, on every route, `503` with `Retry-After: 5`
   and this problem body, and logs where it does. Both outputs come from a
   test center with 500 members in 120 heartbeat files and no store file,
   on a port the system picked:

   ```text
   503 {"detail":"the center is rebuilding its member list from the history store","status":503,"title":"Service Unavailable","type":"https://sipnab.com/problems/unavailable"}
   ```

   ```text
   INFO sipnab::app::fleet_center: fleet center answering 503 on 127.0.0.1:33407 until it serves: the center is rebuilding its member list from the history store
   ```

4. It opens its store file and its history, rebuilds its member list,
   files what the intake and the store file held, and applies retention.
5. It logs `fleet center serving HTTP on <address>` (or `HTTPS`) and
   answers each request from then on.

A start with its store file reads one heartbeat file in step 4. A start
without it reads every heartbeat file of `--retention-hours`, newest first
([The files of the history store](#the-files-of-the-history-store) has the
time for a fleet). A build without the history store answers `the center is
opening its store` in step 3.

**What a member does with the `503`.** It keeps the heartbeat or the call
records in its spool and logs `heartbeats wait in the spool: the center
answered HTTP 503` once. It tries again after the `Retry-After` seconds,
5 s, and delivers the spool once the center serves.

The member reads `Retry-After` as seconds or as an HTTP-date. The wait is
the larger of that value and the member's own backoff: 1 s, then 2 s, 4 s
and so on, never more than one `[fleet] heartbeat_secs`. A value above
300 s waits 300 s, so a wrong value cannot silence a member for hours. The
member ignores a value that is neither seconds nor a date, and a
`Retry-After` on a `401` or `403`.

**A stop during the start.** A SIGTERM or SIGINT during the rebuild in step
4 ends the rebuild before the next file it would read. The center logs the
two lines below and exits 0. It did not rewrite its store file with the
rebuilt list and did not open its intake, so the store file holds the
members it held before the start, and the next start rebuilds again:

```text
INFO sipnab::app::fleet_center: fleet center stopping: a stop was asked for before it served; it ends at the next file of the rebuild, or once the start's filing has ended
INFO sipnab::app::fleet_center: fleet center: the stop ended the rebuild of the member list at start; the store was not rewritten
```

A stop after the rebuild, while the start files, waits for that filing to
end. The center then rewrites its store as it does at any stop, and exits
0. Releases up to 0.5.258 opened the store before they installed the
handlers: a SIGTERM during the rebuild ended the process at once, and a
request waited unanswered until the rebuild ended.

**Verify.** Move a test center's store file aside, start the center with
a history that holds many heartbeat files, and ask for the members at
once:

```bash
curl --cacert tls/ca.pem -s -i -H "Authorization: Bearer $OPS_TOKEN" https://127.0.0.1:8444/v1/fleet/members
```

The answer is `503` with `Retry-After: 5` until the center logs `fleet
center serving`, and `200` with every member after it.

**Troubleshoot.**

- **A supervisor marks the center failed during a long start.** Its
  readiness check gets `503`. Wait for `200`, or for the `fleet center
  serving` line, before you mark the center up.
- **The `503` lasts longer than you expect.** The center has no store file,
  or its store file is older than its newest heartbeat files, so it reads
  the heartbeat files of the whole window. Keep the store file in your
  backups with the history.

## What waits during a filing

**Purpose.** Know which requests the center answers while it files, and
which steps of a filing make a request wait.

The center keeps its members, its store file and its intake behind one lock.
A push, `GET /v1/fleet/members` and the first step of a question each take
that lock for a short time.

A filing of call records has three steps:

1. **Take.** Under the lock, the center opens the intake file and reads its
   header and its length. It reads no record.
2. **Read and write.** Without the lock, the center reads the records up to
   that length, parses them and writes the files of the history store. This
   is the step that takes time. The center answers pushes, status requests
   and questions during it. A record that arrives now goes to the intake and
   waits for the next filing.
3. **End.** Under the lock, the center writes the intake again with only the
   records that arrived during step 2. It kept their lines in memory, so it
   does not read the intake file for this.

A filing of heartbeats has the same three steps over the rows that wait in
memory. The releases 0.5.249 to 0.5.256 held the lock for all three steps of
a filing of call records, so nothing got an answer until the filing ended.

Measured on 2026-11-14 in a release build (Cargo feature set `full`,
aarch64, load average 13 to 22, three runs) with a full intake of 54,000 synthetic call records
(67,412,988 bytes before sealing): steps 1 and 3 together held the lock 19
to 22 ms when no record arrived during the filing, and 28 to 30 ms when
2,000 records arrived during it. Step 1 alone took 23 to 30 microseconds.
Step 2 took 495 to 511 ms without the lock. In the same binary, the three
steps as one under the lock took 607 to 633 ms.

What still waits:

- **One filing at a time.** A second filing, of either class, and the
  retention pass on the history store wait until the running filing ends.
  They hold no lock that a request needs while they wait.
- **A push waits for another push.** The center writes each push to disk
  under the lock before it answers.
- **Steps 1 and 3 of a filing, and the rewrite of the store file and of the
  intake by retention,** hold the lock while they run.

`GET /v1/fleet/calls` opens the intake under the lock in the same way and
reads the waiting records without it. A question asked between step 2 and
step 3 finds a record both in a file and in the intake, and the answer
shows it once.

**A stop during a filing.** A center that stops between step 2 and step 3
leaves the records in the files and in the intake. The next filing, at the
next start, finds them in the files and files none of them twice. The line
`filed 0 call record(s) and rollup(s) in 0 file(s) of the history store; N were in it
already` reports that.

**Why a filing reads the intake safely while pushes arrive.** A push adds
its records after the length that step 1 took, and step 2 reads no byte
past that length. A push also writes one of the two count slots in the
file's header, and step 2 does not read the header again: step 1 read it
while no push was writing. That matters because the center accepts a file
with one count slot that does not check only when exactly one whole
addition follows the counted records. A reader that saw a count slot half
written, with a second push already started, would refuse a file that is
whole. The filing's reader cannot see that state, so the center does not
try a refused read again: a refusal is a real one. When retention or a
repair writes the intake file again, it writes a new file and renames it
into place. Step 2 keeps the file it opened, which nothing writes to.

## Next

- [Verify the history store](fleet-store.md#verify-the-history-store)
- [Run a fleet center](fleet-center.md)
