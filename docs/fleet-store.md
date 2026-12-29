# Encrypt, check and upgrade a fleet center

Use this page when you look after the disk of a [fleet center](fleet-center.md): back up
its key or replace it, check its files after a restore, and move to a newer release or
back.

**Keep one thing in mind: without the store key, nobody can read what the center
saved, and you cannot make the key again.** Copy it to a safe place on the first day.

## Check the store in one command

`sipnab fleet verify` reads every file and changes nothing. The center can keep running.
With the files of [Try it on one machine](fleet-center.md#try-it-on-one-machine):

```bash
sipnab fleet verify --store center.store --store-key-file store.key
```

```text
calls: 1 files, 1 clean, 0 refused, 0 gone, 4 rows
members: 2 files, 2 clean, 0 refused, 0 gone, 6 rows
rollups: 2 files, 2 clean, 0 refused, 0 gone, 2 rows
```

`0 refused` in every line means that all is well. Your numbers of files and rows differ.
[Verify the history store](#verify-the-history-store) explains each refusal.

## Encrypt the center's store

**Purpose.** The center's store holds every member's inventory: node names,
versions, configuration digests, addresses. The center never writes it in
clear. It seals the store file with AES-256-GCM under a key that you keep in
a file, and it refuses to start without that key. A center cannot run with
encryption off.

The outputs below come from a run on 2026-11-10 on one host, with a
development build after 0.5.243 and the files in one working directory.

**Before you start.**

- **sipnab 0.5.244 or later on the center.** Members need no change, and no
  other system does: OpenSIPS, Kamailio, Homer and any HEP collector keep
  their configuration.
- **A place to back up one small file**, apart from the center's disk. Whoever
  holds the key file can read the store. Without the key file nobody can.
- **A center from 0.5.237 to 0.5.243** wrote its store in clear and took no
  key. After the upgrade it does not start until you give it
  `--store-key-file`. [Upgrade a center that stored in clear](#upgrade-a-center-that-stored-in-clear)
  has the steps and the way back.
- **A center from 0.5.244 or 0.5.245, or a member from 0.5.245** wrote
  sealed format 1. A later release reads those files once and writes them
  again as format 2, and neither 0.5.244 nor 0.5.245 reads format 2. To keep
  a way back, stop the center and copy its store and its intake before the
  first start of the new release. A center from 0.5.244 has no intake, so
  only the first command applies to it:

  ```bash
  # Run all of these, in order.
  cp -p /var/lib/sipnab/center.store /var/lib/sipnab/center.store.format1
  cp -p /var/lib/sipnab/center.store.intake /var/lib/sipnab/center.store.intake.format1
  ```

  To go back, stop the center, put the copies back under their own names
  and start the release that wrote them. It then knows nothing the newer
  release stored. A member has nothing to copy: let its spool drain before a
  downgrade, because 0.5.245 moves a format 2 delivery to `failed/` and does
  not send it.

**Steps.**

1. **[center]** Create the key. The file gets mode `0600`. The id it prints
   is not secret: the center logs it, and a refusal names it.

   ```bash
   sipnab fleet keygen --out /etc/sipnab/center.storekey
   ```

   ```text
   store.key: key id ac7b02adecf75d31
   ```

2. **[center]** Copy `/etc/sipnab/center.storekey` to your backup, and note
   the key id beside it.

3. **[center]** Start the center with `--store-key-file`, as
   [Step 1](fleet-center.md#step-1-start-the-center) shows, or add the flag to the service
   unit of a center you upgraded.

4. **To replace the key**, create a second key file, and start the center
   once with the new file as `--store-key-file` and the old one as
   `--store-old-key-file`:

   ```bash
   # Run all of these, in order.
   sipnab fleet keygen --out /etc/sipnab/center.storekey.2
   sipnab fleet serve --listen 127.0.0.1:8444 --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey.2 \
     --store-old-key-file /etc/sipnab/center.storekey \
     --signing-key-file /etc/sipnab/center.signing \
     --tls-cert /etc/sipnab/center.crt --tls-key /etc/sipnab/center.key
   ```

   ```text
   INFO sipnab::app::fleet_center: fleet center store encryption sealed, key id dd70bddbd340fae5, 1 old key(s)
   ```

   The center rewrites the store file under the new key as it starts. It
   does not rewrite the files of the history store: each history file stays
   under the key that wrote it until retention removes it. That is
   `--calls-retention-days` (default 90) for call records and
   `--retention-hours` (default 72) for heartbeats. Back up the new key
   file.

   - **A center without the history store** (its `--version` does not list
     `fleet-store`): from the next start on, leave `--store-old-key-file`
     out and destroy the old key.
   - **A center with the history store:** keep the old key file and
     `--store-old-key-file` on every start until `sipnab fleet verify` with
     the new key alone refuses no file
     ([Verify the history store](#verify-the-history-store)). That takes
     until retention has removed every history file written under the old
     key: the longer of the two periods after the rotation, 90 days with
     the defaults. Only then destroy the old key. A center that starts without the old key
     runs, and refuses each of those files with `was written under key id
     <id>, which is not loaded`
     ([Keep call history at the center](fleet-history.md#keep-call-history-at-the-center)
     has the entry). Nothing reads a history file after you destroy its
     key.

### Upgrade a center that stored in clear

Releases 0.5.237 to 0.5.243 wrote the store in clear. To upgrade such a
center:

1. **[center]** Stop the center. To keep a way back that loses no member,
   copy the store aside, and treat the copy as every member's inventory in
   clear:

   ```bash
   cp -p /var/lib/sipnab/center.store /var/lib/sipnab/center.store.clear
   ```

2. **[center]** Install the new sipnab, create the key as in step 1 above and
   back it up.
3. **[center]** Add `--store-key-file /etc/sipnab/center.storekey` to the
   center's command line or service unit, and start it. On this first start
   the center reads the clear store, writes a sealed copy beside it, waits
   until that copy is on disk, reads it back, and only then puts it in the
   store's place. A stop or a failure before that leaves the clear store as
   it was. The center logs one warning that the store `held <n> member(s) in
   clear` and `is sealed now`. The old bytes may stay in the disk's free
   space until the file system reuses it.
4. **[center]** When the members list is right, delete the copy from step 1.

**To go back** to 0.5.243 or earlier: stop the center, and put the copy from
step 1 back as the store, or move the sealed store away to start with an
empty one. Do this before the older release starts: it cannot read a sealed
store, and it either stops at start or starts with no members and writes
over the file. Then install the older sipnab and start it without
`--store-key-file`. With an empty store, the center lists each member again
at its next heartbeat, and does not list a member that is silent then.

**Verify.**

- The center's first log line names the key id that `keygen` printed.
- The store is a sealed file. Its first four bytes are `SNFS`, and no
  member's name is in it:

  ```bash
  # Run all of these, in order.
  head -c 4 /var/lib/sipnab/center.store; echo
  grep -c edge-a /var/lib/sipnab/center.store
  ```

  ```text
  SNFS
  0
  ```

- `GET /v1/fleet/members` lists the same members after a restart.

**What it covers and what it does not.** The center seals the store file and
the file it stages a rewrite in, and writes no other file. It authenticates
each record with the record's position in the file, so a changed byte, a
moved record or a store cut short stops the center at start. That includes
records removed from the end of the file: after each append is on disk the
center writes an authenticated count of the file's entries into the file's
header, and the center refuses a file that holds fewer entries than its
count (`was cut at its end`). The same holds for the intake beside the store
and for a member's sealed deliveries. Two things it cannot detect: someone
deleting the whole store, and someone putting back an earlier copy of the
whole file, which is a valid file with its own valid count. Releases 0.5.244
and 0.5.245 wrote no count (sealed format 1). This release reads such a file
once at start and writes it again with one (format 2), and an earlier
release does not read a format 2 file. `--store-encryption` names how the center encrypts
the store. This release has one mechanism, `sealed`, and refuses the values
`modular` and `both`.

**Troubleshoot.** Each message stops the center with exit `2`, and none
shows a key.

- **`--store-key-file is required`.** The center has no key. Create one and
  pass it:

  ```text
  sipnab fleet serve: --store-key-file is required: the center encrypts everything it stores. Create a key with `sipnab fleet keygen --out FILE` and pass --store-key-file FILE
  ```

- **`which is not loaded`, after a key id.** The store is under
  another key than the one given. Give the file of the key with that id as
  `--store-key-file`, or as `--store-old-key-file` beside a new key. The
  center leaves the store as it found it:

  ```text
  sipnab fleet serve: --store 'center.store': sealed layer: the file was written under key id ac7b02adecf75d31, which is not loaded; give that key's file with --store-old-key-file
  ```

- **`did not authenticate`, `was truncated`, or `was cut at its end`.**
  Something changed the store or cut it short after the center wrote it. The
  center leaves it as it found it. Restore the store from a copy, or move it
  away and start with an empty store: the members report again within one
  heartbeat interval each, and the list loses only a member that is silent
  now. When the message names the intake (`center.store.intake`), the same
  two choices apply to that file. An empty intake holds none of the call
  records the old one held.

  ```text
  sipnab fleet serve: --store 'center.store': sealed layer: the file has a header that did not authenticate (the file was modified, or the key is wrong)
  ```

  A store with records removed from its end:

  ```text
  sipnab fleet serve: --store 'center.store': sealed layer: the file was cut at its end: it holds 3 of the 5 entries it was written with
  ```

- **`has a record <n> that did not authenticate`, on a file no one
  changed.** A center from 0.5.244 to 0.5.247 left this state when
  an append failed, for example on a full disk, and a later append worked.
  The center logged `fleet center: the store could not be written:` at the
  time and kept running. The center sealed the record after the failure for
  a position the file does not reach, so the file does not open at the next
  start. This release does not leave a file in that state. It does not read
  one that is in it:

  ```text
  sipnab fleet serve: --store 'center.store': sealed layer: the file has a record 4 that did not authenticate (the file was modified, or its records were moved)
  ```

  Which file the message names decides what the center loses.

  - The store (`--store '<file>'`). Those releases wrote the store again
    in each minute in which a heartbeat arrived and when the center stopped
    on a signal, and that removed the state. A store is in it only when the
    center stopped another way before the next rewrite. Move the store away
    and start the center. It starts with an empty store. Each member
    reports again within one heartbeat interval, and the list loses only a
    member that is silent now.
  - The intake (`the intake '<file>.intake'`, from 0.5.245 to 0.5.247).
    Those releases wrote the intake again only to remove records past the
    retention or the intake's size, and that rewrite failed on a file in
    this state, with the warning `fleet center: the intake was not
    rewritten:`. Move the intake away and start the center. It starts with
    an empty intake and holds none of the call records the old file held.
    The members do not send them again.

  Keep the file you moved away until you have checked the center: start it,
  wait one heartbeat interval, and read `GET /v1/fleet/members`. No sipnab
  command reads a part of a sealed file that does not open.

- **`can be read or written by other users`**, naming the key file. Run
  `chmod 600` on it:

  ```text
  sipnab fleet serve: --store-key-file 'store.key' can be read or written by other users (mode 0644); chmod 600 it
  ```

- **`is not a key`.** The file does not hold 32 bytes in base64. Use the file
  `keygen` wrote, unchanged:

  ```text
  sipnab fleet serve: --store-key-file 'bad.key' is not a key: it holds 3 bytes, and a key is 32; create a key with `sipnab fleet keygen --out FILE`
  ```

- **`File exists`, from `keygen`.** `keygen` never overwrites a file, because
  it may be the only copy of a key. Name a new file:

  ```text
  sipnab fleet keygen: --out 'store.key': File exists (os error 17)
  ```

- **`this build cannot read or write Parquet modular encryption`.** Leave
  `--store-encryption` out, or set it to `sealed`:

  ```text
  sipnab fleet serve: --store-encryption modular: this build cannot read or write Parquet modular encryption; `sealed` is the one value it runs under
  ```

## Verify the history store

**Purpose.** `sipnab fleet verify` reads every row of every file of the
history store and reports each file it refuses. A question to the center
builds only the rows it selects, so a file with a row that does not parse
goes unnoticed until a question selects that row. This command selects
every row of every file. Run it after you restore the store from a backup,
after a disk fault, before you destroy an old store key, and on a schedule
if you want to know about a refused file before a question finds it.

For each file the command makes these checks in this order, and reports the
first one that fails:

1. It reads the file.
2. It opens the sealed layer under a key you gave. The layer must hold every
   record whole and name the path the file is at.
3. It reads the Parquet footer. The schema must be one this build reads
   (for call records, with or without the `keys` column), and this build
   must read the codec of every column.
4. It builds every row: each JSON value, send time and text must parse.
5. It compares the rows with the path. Every row's receive time must be on
   the UTC day of the `date=` directory. The earliest and the latest receive
   time must be the two times in the name, and the mark in the name must be
   the mark of the rows. For a file that release 0.5.249 wrote under
   `member=<id>`, every row must be of that member, and the first row must
   have the stream and the position in the name.

**What it does not check.** It does not look for a row that two files hold.
It does not read the store file or the intake of call records. It reads only
files under the names the store writes: another file in one of the
directories is not a file of the store, and the center does not read it
either.

**Prerequisites.**

- A build whose `--version` lists `fleet-store`: the build the center runs.
  A build without the history store exits `2` and says so.
- The store key file, and the file of every earlier key that a history file
  can still be under. A key rotation does not rewrite the history files:
  each stays under the key that wrote it until retention removes it.
- Read access to `<store>.parquet`. Run the command as the center's user.
  A run that root starts reads the key files as root, so they can stay
  `root` mode 0600. It then lists and reads the history files as `--user`,
  else `nobody`. "A pass that root starts", below, has the details.
- Nothing changes on a member or on the center. You do not stop the center:
  the command creates, changes and removes nothing. When retention removes a
  file between the command's listing and its read, the command counts the
  file as `gone` and does not refuse it.

**Steps.**

1. **[center]** Run the pass with the center's `--store` and key:

   ```bash
   sipnab fleet verify --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey
   ```

   ```text
   calls: 20 files, 20 clean, 0 refused, 0 gone, 1080000 rows
   members: 1440 files, 1440 clean, 0 refused, 0 gone, 2880000 rows
   rollups: 0 files, 0 clean, 0 refused, 0 gone, 0 rows
   ```

   The command prints one line for each class when it ends: call records,
   heartbeats and [rollups](fleet-traffic.md). `files` is the
   number of files it listed, and `rows` is the number of rows in the clean
   files. The outputs on this page are from a test store of synthetic rows
   for one day: 20 filings of 54,000 call records and one filing a minute
   of 2,000 members' heartbeats.

2. **[center]** To read less, name a class (`calls`, `members` or
   `rollups`) or a window of UTC days. Both days belong to the window:

   ```bash
   sipnab fleet verify --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey \
     --class calls --from 2026-11-01 --to 2026-11-07
   ```

3. **[center]** After a key rotation, name the earlier key too, as the
   center does:

   ```bash
   sipnab fleet verify --store /var/lib/sipnab/center.store \
     --store-key-file /etc/sipnab/center.storekey.2 \
     --store-old-key-file /etc/sipnab/center.storekey
   ```

   Run it once without `--store-old-key-file` before you destroy the old
   key. Each file it then refuses with `was written under key id` is a file
   that only the old key opens.

4. **[center]** For a script, add `--json`. The command then prints one JSON
   document on one line and no other line. Here it is through `jq .`, for
   the test store with one file cut in half:

   ```json
   {
     "classes": [
       {
         "class": "calls",
         "clean": 19,
         "files": 20,
         "gone": 0,
         "refused": 1,
         "rows": 1026000
       },
       {
         "class": "members",
         "clean": 1440,
         "files": 1440,
         "gone": 0,
         "refused": 0,
         "rows": 2880000
       }
     ],
     "refused": [
       {
         "class": "calls",
         "file": "calls/date=2026-11-11/1794355200000-1794355253999-h39bb7d2c07e281e0.sealed",
         "reason": "sealed layer: the file was truncated: it ends before its records do"
       }
     ],
     "result": "refused",
     "started_at": "2026-11-15T10:36:21Z",
     "version": "0.5.256"
   }
   ```

   `started_at` is when the pass started and `version` is the version of the
   program that ran it. `result` is `clean` or `refused`.

**Check a backup copy.** The command is also the check of a backup. Restore
or copy the history directory to any place, keep its name as the name of a
store file with `.parquet` added, and give that store file's path as
`--store`. The store file itself need not be there, because the command
does not read it. The paths under the history directory must be the ones
the center wrote: the sealed layer of each file names the file's path under
that directory.

```bash
sipnab fleet verify --store /mnt/restore/center.store \
  --store-key-file /etc/sipnab/center.storekey
```

**A pass that root starts.** The command does not stay root.

- It reads `--store-key-file` and every `--store-old-key-file` as root.
- Then it runs as `--user`, else `nobody`, and lists and reads the history
  files as that user. The command reads no configuration file, so
  `[privilege] user` does not name the user.
- That user must read `<store>.parquet`, every directory in it and every
  file in them. When it cannot, the command reads no history file, exits
  `2` and names the path and three ways out:

  ```text
  sipnab fleet verify: started as root, this command runs as user 'nobody', and 'nobody' cannot read '/var/lib/sipnab/center.store.parquet' (the history store of --store). Nothing was created. Choose one: chown nobody '/var/lib/sipnab/center.store.parquet'; run it with --user USER, naming a user who can; or pass --no-priv-drop to keep root
  ```

  For a center's store, take the second way and name the center's user:
  `--user sipnab`. Do not change the owner of a store that a center uses,
  because the center must keep its write access.
- `--no-priv-drop` keeps root for the whole pass and logs one warning line.
- A pass that root did not start changes in nothing, and `--user` has no
  effect on it.

**Verify.** The exit status is the verdict:

| Exit status | Meaning |
|---|---|
| `0` | The command refused no file. Files that were `gone` do not change this. |
| `1` | The command refused at least one file. Each has one `refused:` line, or one entry under `refused` with `--json`. |
| `2` | The pass did not run: the command refused an argument or a key file, it cannot read a directory of the store, the user a run started as root drops to cannot read the store, there is no `<store>.parquet` directory beside `--store`, or the build has no history store. |

A store that has filed nothing yet has the directory and no file: the
command prints `0 files` for each class and exits `0`.

**How long a pass takes.** Measured on 2026-11-15 with a release build on
an NVIDIA Jetson AGX Thor (aarch64, 14 processors), with other jobs running
on the host (load average 17 to 28). The pass read the test store above:
583,543,021 bytes of call record files and 441,207,414 bytes of heartbeat
files. Each
time is one run of the command, from its start to its exit, over three
rounds:

| Pass | Files | Rows | Time |
|---|---|---|---|
| `--class calls` | 20 | 1,080,000 | 2.8 to 6.2 s |
| `--class members` | 1,440 | 2,880,000 | 4.2 to 9.0 s |
| Both classes | 1,460 | 3,960,000 | 8.6 to 13.0 s |

The pass reads every file of the classes it checks, whole.

**Troubleshoot.** A refused file has one line, the path and the first
reason:

```text
refused: calls/date=2026-11-11/1794355200000-1794355253999-h39bb7d2c07e281e0.sealed: sealed layer: the file was truncated: it ends before its records do
```

- **`sealed layer: the file was written under key id <id>, which is not
  loaded`.** The file is under an earlier store key. Give that key's file
  with `--store-old-key-file`. Start the center with it too, or the center
  refuses the same file for each question that reads it.
- **`sealed layer:` with `did not authenticate`, `was truncated` or `was cut
  at its end`.** The file changed after the center wrote it. Restore the
  file from a backup and run the command again.
- **`sealed layer: the file was written as '<path>' and is not at that
  path`.** Someone moved or renamed the file. Move it back to the path the
  message gives.
- **`parquet:` with a row number.** A row does not parse. The center seals
  each file, so only a defect in the release that wrote the file produces
  such a row. Keep the file and report the line with the version of the
  release that wrote the file. The center still answers every question that
  does not select the row.
- **`rows:`.** The file opens and every row parses, and the rows are not the
  rows the path names: a row of another day or member, another earliest or
  latest time, or another mark. The center seals the path into the file, so
  only a defect in the release that wrote the file produces this. Keep the
  file and report the line.
- **`no history directory '<path>': nothing to verify` and exit `2`.**
  `--store` does not name the center's store file, or the build that runs
  the center has no history store. Compare the path with the `--store` of
  the center's service unit.
- **`is a pipe or FIFO, not a file of the history store`.** The entry under
  a history file's name is not a regular file. The message names a
  character device, a block device or a socket in the same way. The center
  writes only regular files, and it refuses the same entry for each question
  that reads it. Neither the command nor the center opens such an entry for
  reading. Find out who made it, then remove it.
- **`started as root, this command runs as user` and exit `2`.** Root
  started the pass, and the user it runs as cannot read the path in the
  message. Run it with `--user` and the center's user. "A pass that root
  starts", above, has the other ways.
- **A file is `gone`.** Retention removed it during the pass. Nothing is
  wrong.

[Fleet verify](errors.md#fleet-verify-sipnab-fleet-verify) lists each
message.

## Upgrade a center to compressed history files

**Purpose.** Since release 0.5.254 the center compresses every history file it
writes, call records and heartbeats, with zstd at level 1. Releases 0.5.249
to 0.5.253 wrote the same rows without compression. This section says what
an upgrade changes on disk, how to see it, and what a downgrade does.

What the compression gives, measured on 2026-12-18 on the code after release
0.5.299 that added the call records' `keys` column, on synthetic rows: the test
`edge_a_filing_is_measured_with_and_without_the_codec`, with 200 members and
4 call records for each. It writes each file both ways:

| One sealed file | Without compression, as 0.5.249 to 0.5.253 wrote it, bytes | With zstd, bytes | Share |
|---|---|---|---|
| One heartbeat of each of 200 members | 90,020 | 7,819 | 8.7% |
| 800 call records | 661,446 | 30,091 | 4.5% |

The share depends on the rows. An inventory or a call record repeats most of
its field names and many of its values from row to row, and that is what the
codec removes. The rows of that test repeat more than the rows of a
fleet do. In a second measurement on 2026-11-13, each row held digests, addresses and
counters of its own, as `GET /v1/inventory` and `GET /v1/dialogs/:call_id`
answer them: a heartbeat file was 11.7% of its uncompressed size and a call
record file 10.7%. Text that does not repeat does not shrink.

The cost is time in each filing and each read. In that second measurement,
in a release build on aarch64, encoding 2,000 heartbeats took 9.8 ms with
zstd and 3.7 ms without, and encoding 20,000 call records took 98 ms and 59
ms. Decoding the 20,000 call records took 17.7 ms and 7.6 ms.

The codec also makes the binary larger. These are the sizes of the stripped
binary that each build job of the release workflow printed for 0.5.253 and
for 0.5.254, the first release with the codec:

| Release build | 0.5.253, bytes | 0.5.254, bytes | Change |
|---|---|---|---|
| aarch64 gnu | 27,103,912 | 27,693,832 | +589,920 |
| x86_64 gnu | 31,853,960 | 32,532,744 | +678,784 |
| aarch64 musl (static) | 20,944,840 | 20,944,840 | 0 |
| x86_64 musl (static) | 25,385,600 | 25,389,696 | +4,096 |
| aarch64 gnu `-noaudio` | 23,433,392 | 23,433,392 | 0 |
| x86_64 gnu `-noaudio` | 27,588,816 | 27,596,304 | +7,488 |

The static musl builds and the `-noaudio` packages do not link the history
store, so they do not link the codec. Release 0.5.254 also added regular
expressions to the MCP tool `search_messages`, and all six builds hold that
change. No build measured the two changes apart: the 4,096 and 7,488 bytes
of the x86_64 builds without the store are not the codec's, and the growth
of the two gnu builds holds both changes.

**Before you start.**

- **A center with the history store.** The compression is part of the
  history store and has no flag and no setting. See [Keep call history at
  the center](fleet-history.md#keep-call-history-at-the-center) for the builds that carry
  the store.
- **Other systems.** Nothing changes on a member, and a member of any
  release that pushes to the center needs no upgrade. Nothing changes on
  OpenSIPS, Kamailio, Homer or any HEP collector. `GET /v1/fleet/calls` and
  `GET /v1/fleet/members/{id}/history` answer the same JSON as before, so a
  script that reads them needs no change. A backup of `<store>.parquet`
  copies smaller files from the day of the upgrade on.
- **The files on disk stay as they are.** The center does not rewrite a file
  an earlier release wrote. Those files stay uncompressed until the
  retention removes their day, and the center answers from them and from
  the new files together.
- **A downgrade does not read the new files.** Releases 0.5.249 to 0.5.253
  have no zstd reader. A center of one of those releases leaves the
  compressed files on disk, answers no row from them, and names each of
  them under `refused` in the answer. Upgrade again and the rows are back.
  Keep this in mind before you move a center back to an earlier release.

**Steps.**

1. **[center]** Read the size of the history directory before the upgrade:

   ```bash
   du -sb /var/lib/sipnab/center.store.parquet
   ```

2. **[center]** Install this release and start the center with the command
   line it had. No flag is new.

3. **[center]** Wait for one filing. The center files the heartbeats and the
   call records it received every `--calls-flush-secs` (60 seconds by
   default), and writes no file when it received no new row.

**Verify.**

1. **[center]** List the heartbeat files of today with their sizes. The
   files written after the upgrade are smaller than the files of the same
   fleet written before it:

   ```bash
   ls -l /var/lib/sipnab/center.store.parquet/members/date=$(date -u +%F)
   ```

2. **[controller]** Ask for the call records of a window that spans the
   upgrade. The answer holds rows from before and from after it, and
   `refused` is empty:

   ```bash
   curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $OPS_TOKEN" \
     'https://127.0.0.1:8444/v1/fleet/calls?from=2026-11-14T00:00:00Z&to=2026-11-15T00:00:00Z&limit=1000' \
     | jq '{rows: (.calls | length), refused}'
   ```

**Troubleshoot.**

- **The files written after the upgrade are as large as the files before
  it.** The center that wrote them is not this release. Run `sipnab
  --version` on the center's host and check which binary the service
  starts.
- **After a downgrade, an answer lacks the newest rows and `refused` names
  files with a reason that ends `Disabled feature at compile time: zstd`.**
  The center is a release from 0.5.249 to 0.5.253 and the files are
  compressed. The files are intact. Install this release or a later one.
- **A reason reads `parquet: column received_at is compressed with snappy;
  this build reads zstd and uncompressed files`**, or names another codec.
  A release newer than this one wrote the file with a codec this release
  does not link. Install the release that wrote it. See [the error
  reference](errors.md#parquet-column-column-is-compressed-with-codec-this-build-reads-zstd-and-uncompressed-files).

## Roll a center back to an earlier release

**Purpose.** This section says which history files a center reads after you
move it back to an earlier release, and how to avoid losing sight of call
records you filed after the upgrade. It also says what an earlier center does
with the tokens, the revocation file and the flags of this release. The
statements about 0.5.300 come from runs on 2026-12-22, with the released
0.5.300 on files that a development build after it had written.

- **From release 0.5.300 on, a center reads history files with columns it
  does not know.** It reads the columns it knows by name and skips the rest.
  A later release that adds a column to a history file does not hide its
  files from a center you roll back to 0.5.300 or later.
- **A center of 0.5.300 reads every file 0.5.301 writes.** It lists the
  members, answers their call records with an empty `refused`, and `sipnab
  fleet verify` refuses no file.
- **A center of 0.5.300 refuses a token with the audience `fleet`.** Every
  `fleet-report` token 0.5.301 mints has it, and so does a reader's token
  minted with `--token-audience fleet`. The center answers `401`, and the
  records of a member with such a token wait in its spool.
- **A center of 0.5.300 reads only plain ids in `--revoked-file`.** A line
  with `not-before=` or `jti:` revokes nothing there, so the center takes
  the token you revoked with it. A single byte in the file that is not
  UTF-8 turns off the whole list.
- **A center of 0.5.300 removes call records from an intake over 64 MiB.**
  The intake gets that large only with `--intake-high-water-mib` over 64.
  The center files the intake into the history store when it stops, so a
  clean stop leaves nothing there to remove.
- **A center of 0.5.299 or earlier does not read the call record files of
  0.5.300 or later.** Those releases read only a file whose columns are the
  ones they write, and 0.5.300 adds the `keys` column to every call record
  file. Started on a store that 0.5.300 or later wrote, such a center answers
  no row from those files and names each of them under `refused` in `GET
  /v1/fleet/calls`, with this reason:

  ```text
  parquet: the file's schema is not the call record schema this build reads
  ```

  `sipnab fleet verify` counts the same files as refused and exits 1. The
  heartbeat and rollup files still read, and the files themselves are intact.

**Before you start.**

- **The release to go back to.** Choose 0.5.300 or later: it skips a
  column a later release adds.
- **0.5.299 or earlier, when you must.** The call records the center filed
  since the upgrade disappear from its answers until you upgrade the center
  again. Plan the upgrade back before the call record retention removes
  those days.

**Steps.**

1. **[center]** For 0.5.300 or earlier, list the revocation entries it
   cannot read:

   ```bash
   grep -E '^[[:space:]]*jti:|not-before=' /etc/sipnab/center.revoked
   ```

   Replace each one with the token id alone. That id then has no working
   token: give that member or reader a token with another id in step 4.

2. **[center]** Take the flags the earlier release does not have out of the
   command line. 0.5.300 exits 2 on `--forget-after-days`, `--alert-exec`,
   `--history-max-gib`, `--intake-high-water-mib` and
   `--tls-bind-token-to-cert`.

3. **[center]** Stop the center with SIGTERM, as `systemctl stop` does.
   Install the earlier release and start it.

4. **[center]** For 0.5.300 or earlier, mint a new token with that release
   for each member and reader whose token has the audience `fleet`, as
   [step 2](fleet-center.md#step-2-mint-a-token-for-each-member-and-for-each-reader) shows,
   without `--token-audience`. 0.5.301 takes these tokens too. A member of
   0.5.301 reads its token file again when it changes; restart a member of
   0.5.300 or earlier.

**Verify.**

1. **[controller]** Ask for the call records of a window after the upgrade.
   `refused` is empty when the earlier release is 0.5.300 or later:

   ```bash
   curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $OPS_TOKEN" \
     'https://127.0.0.1:8444/v1/fleet/calls?limit=1000' \
     | jq '{rows: (.calls | length), complete, refused}'
   ```

**Troubleshoot.**

- **Every member logs `the center refused this member's token (HTTP 401)`.**
  The center runs 0.5.300 or earlier and the tokens have the audience
  `fleet`. Do step 4.
- **`refused` names every call record file since the upgrade, each with
  `parquet: the file's schema is not the call record schema this build
  reads`.** The center runs 0.5.299 or earlier. Install 0.5.300 or later
  again: the rows are back at the next question.

## Next

- [Keep the history of a fleet](fleet-history.md)
- [Error messages of the center](errors.md#fleet-center-sipnab-fleet-serve)
