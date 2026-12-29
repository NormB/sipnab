# Manage the members of a fleet

Use this page when a [fleet center](fleet-center.md) runs, and you must change who
reports to it or who may read it: renew a token before it expires, take one back, or
give a colleague access to some of the members only.

**Words on this page.** A *member* is one running sipnab. The *center* is the sipnab
that the members report to. A *token* is a password that works for one purpose and
for a limited time.

## What a member shows about its reporting

A member's inventory (`GET /v1/inventory`, the MCP `fleet_inventory` tool, and
each heartbeat it sends) has a `fleet_report` object while the run is a
member:

| Field | Meaning |
|---|---|
| `center` | The center's URL. |
| `state` | `delivering`, or `waiting` while the center cannot take the spool. |
| `waiting_reason` | Why the spool waits, as the `heartbeats wait in the spool` line says. |
| `waiting_files` | Files waiting in the spool, of every kind. |
| `waiting_call_batches` | Of those, sealed files of call records. |
| `oldest_waiting_at` | When the member wrote the oldest waiting file, on the member's clock. |
| `failed_files` | Files the center refused for good, in `failed/`. |
| `last_delivered_at` | When the center last took a delivery. |
| `last_status` | The HTTP status of the center's last answer. |
| `token_expires_at` | When the member's token expires, read from the token. |

The member's `/metrics` publishes the same as `sipnab_fleet_report_*` series
([Prometheus metrics](prometheus-metrics.md#fleet-member-reporting)).

## Renew a member's token

**Purpose.** A member's token expires at the time its `--api-token-ttl` set
when the center minted it. From then on the center refuses it and the member's
records wait in its spool. Write a new token before that time, and the
member goes on without a restart.

**Before you start.**

- The center's signing key, on the center.
- Write access to the member's token file (`[fleet] report_token_file`).

**Steps:**

1. **[member]** Read when the token expires. The member's inventory has it
   as `fleet_report.token_expires_at`, and the center lists it for each
   member under `self_reported.inventory.fleet_report`. A scrape of the member's
   `/metrics` has it as `sipnab_fleet_report_token_expires_timestamp_seconds`.
   From 7 days before, the member logs a warning once a day. This line and
   the one under **Verify** come from a run on 2026-12-19 on one host, the
   token file under `/tmp/FleetRun/run/etc`:

   ```text
   WARN sipnab::app::fleet_member: fleet member: the token in '/tmp/FleetRun/run/etc/edge-r.report.token' expires at 2026-12-25T14:17:38Z, in 5 d 23 h; mint a new fleet-report token with the center's key and write it to that file: the member reads it again when it changes
   ```

2. **[center]** Mint a new token with the same id, as in
   [step 2 of the setup](fleet-center.md#step-2-mint-a-token-for-each-member-and-for-each-reader):

   ```bash
   sipnab --mint-token --token-scope fleet-report --token-id edge-a \
     --api-signing-key-file /etc/sipnab/center.signing --api-token-ttl 7776000
   ```

3. **[member]** Write it to a new file beside the token file, mode `0600`,
   owned by the user the run reads it as, then rename it over the token file:

   ```bash
   # Run all of these, in order.
   install -m 600 -o sipnab /dev/null /etc/sipnab/fleet/edge-a.report.token.new
   printf '%s\n' "$TOKEN" > /etc/sipnab/fleet/edge-a.report.token.new
   mv /etc/sipnab/fleet/edge-a.report.token.new /etc/sipnab/fleet/edge-a.report.token
   ```

   The rename replaces the file at once, so the member never reads half a
   token.

**Verify:** the member logs that it uses the new token, with its expiry:

```text
INFO sipnab::app::fleet_member: fleet member: the token file '/tmp/FleetRun/run/etc/edge-r.report.token' changed; its token is used from now on (token expires at 2027-03-19T14:18:51Z)
```

Its inventory's `fleet_report.token_expires_at` shows the new time at the
next delivery.

**Troubleshoot:**

- **`changed but was not read again`.** The run's user
  cannot read the new file, other users can read it, or it does not
  hold one token on one line. The member keeps the old token. Fix the file;
  the member reads it again when it changes again.
- **The center still answers `401`.** Someone minted the new token with another
  key, or its id is in the center's `--revoked-file`. Mint it with the
  center's `--signing-key-file`, and remove the id from the revoked file.

## Scope a reader to some members

From 0.5.303 on. A reader token reaches every member unless it carries a
`members` claim: patterns of member ids, in which `*` stands for any run of
characters and `?` for one. On every reader route the center answers about the members the
patterns match only: the members list and the alerts leave the others out,
the calls, traffic and legs hold no record of theirs, `members_waiting` names
none of them, and a question that names another member gets `403`. The
`intake` and `history` totals of the members answer, `GET /metrics` and
`GET /v1/inventory` stay those of the whole center and name no member. A center of release 0.5.302 or earlier ignores the
claim.

- **[center]** Mint a reader for the members whose ids start with `edge-`:

  ```bash
  sipnab --api-signing-key-file /etc/sipnab/center.signing --mint-token \
    --token-audience fleet --token-scope inventory --token-id reader-east \
    --token-members 'edge-*'
  ```

- **[center]** Check it: the members list holds only those members, and the
  center refuses a question about another:

  ```bash
  # Run all of these, in order.
  curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $EAST_TOKEN" \
    https://127.0.0.1:8444/v1/fleet/members | jq -r '.members[].member'
  curl -s -o /dev/null -w '%{http_code}\n' --cacert /etc/sipnab/fleet/internal-ca.pem \
    -H "Authorization: Bearer $EAST_TOKEN" 'https://127.0.0.1:8444/v1/fleet/traffic?member=west-a'
  ```

  ```text
  edge-a
  edge-b
  403
  ```

## Revoke a member

- **[center]** Start the center with `--revoked-file`, and add the member's
  token id to that file, one per line. sipnab re-reads the file when it
  changes, so the center keeps running. This run revoked `edge-a`:

  ```bash
  echo edge-a >> /etc/sipnab/center.revoked
  ```

  `edge-a`'s next heartbeat gets `401`, and `edge-b`'s still gets `200`. The
  members list keeps `edge-a`'s last heartbeat, silent, until
  `--forget-after-days` passes.

- **[center]** To take `edge-a` back under the same name without taking its
  old token back, replace its line with a `not-before` time, then mint
  `edge-a` a new token:

  ```text
  edge-a not-before=2026-12-19T15:00:00Z
  ```

  The center refuses every `edge-a` token minted before that time, and every
  token from an earlier release, which does not carry its mint time.
  It takes the tokens minted after.

- **[center]** To refuse one token and no other token of its id, add its
  `jti` as `jti:<value>`. The `jti` is in the token's payload, the part
  between the two dots:

  ```bash
  cut -d. -f2 <<<"$TOKEN" | basenc --base64url -d 2>/dev/null; echo
  ```

  A token minted again for the same id has another `jti`, and the center
  takes it.

- **When the center cannot read the file.** It keeps the list it last read,
  and logs `cannot be read` once for each new error. When it has read no list
  since it started, it refuses every token until it can read one. Removing
  the file or its permissions never takes a revoked token back.

## Send a heartbeat by hand

Use this to test the way from a machine to the center before sipnab reports from
there, or to write a member of your own. A heartbeat is one JSON record per line, `POST`ed to `/v1/fleet/ingest` with
the member's token:

| Field | Meaning |
|---|---|
| `schema_version` | `1`. |
| `kind` | `heartbeat`. |
| `stream` | The member's delivery stream: 1 to 64 letters, digits, `.`, `_` or `-`, chosen once. |
| `seq` | The record's place in the stream, from `1`. |
| `sent_at` | When the member wrote it, [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html). |
| `heartbeat_secs` | How often the member sends one, 1 to 3600. |
| `inventory` | The member's `GET /v1/inventory` answer. |

The center counts a record once, by its member, `stream` and `seq`. It
remembers every position it accepted of a member's last 8 streams
(`MAX_STREAMS`), in whatever order the positions arrive, so a record is a
duplicate only when the center accepted that position of that stream before.
A record of a stream the center does not remember is new, whatever its
`sent_at` says: a member that recreates its spool starts a new stream, and
its records count even when its clock was ahead before. The center counts a
batch sent twice once, also after it restarts. From 0.5.303 on,
`verified.duplicates` in the members answer counts each member's duplicates since the center started, and
the center logs them, at most one line a minute for each member:

```text
INFO sipnab::app::fleet_center: fleet center: 3 record(s) of member 'edge-a' were sent again and not stored again; 3 since the center started
```

When more than 64 gaps (`MAX_RUNS`) of one stream are open, the center stops
waiting for the oldest one and logs its positions:

```text
WARN sipnab::app::fleet_center: fleet member 'edge-a': positions 3 to 7 of stream 'a1b2c3' never arrived, and 64 later gaps are open; the center stops waiting for them and counts a record at one of them as a duplicate
```

A member's records that change stream back and forth come from more than one
process under the member's token, such as a copied host. One heartbeat sent by
hand beside a running member changes stream twice and is no conflict. When
the records change stream 3 times within 3 of the member's heartbeat
intervals, the members answer sets `identity_conflict` to `true`, `GET
/v1/fleet/alerts` raises the rule `identity_conflict`, and the center logs:

```text
WARN sipnab::app::fleet_center: fleet member 'edge-a': its records came from 2 streams in turn within 90 s; more than one process may report under this member's token (identity_conflict)
```

Send it while no member runs under `edge-a`'s token. Beside a running
member, the heartbeat by hand can come back as a duplicate: `now | todate`
drops the fraction of a second, so its `sent_at` may not be later than the
member's last one.

- **[member]** Send `edge-a`'s inventory as a heartbeat:

  The server here presents the certificate that `sipnab cert create --dir tls`
  makes, and its clients trust `tls/ca.pem`. Make it once:
  [Make a certificate](auth.md#make-a-certificate).

  ```bash
  # Run all of these, in order.
  curl --cacert tls/ca.pem -s -H "Authorization: Bearer $EDGE_A_INVENTORY_TOKEN" https://127.0.0.1:18080/v1/inventory \
    | jq -c '{schema_version: 1, kind: "heartbeat", stream: "edge-a-manual", seq: 1, sent_at: (now | todate), heartbeat_secs: 30, inventory: .}' \
    > heartbeat.ndjson
  curl -s --cacert /etc/sipnab/fleet/internal-ca.pem -H "Authorization: Bearer $EDGE_A_REPORT_TOKEN" \
    -H 'Content-Type: application/x-ndjson' --data-binary @heartbeat.ndjson \
    https://127.0.0.1:8444/v1/fleet/ingest
  ```

  ```text
  {"accepted":1,"calls":0,"duplicate":0,"member":"edge-a","rollups":0}
  ```

  Sent again, the same file is a duplicate:

  ```text
  {"accepted":0,"calls":0,"duplicate":1,"member":"edge-a","rollups":0}
  ```

## Next

- [Set up authentication](auth.md)
- [Watch the center](fleet-center.md#watch-the-center)
