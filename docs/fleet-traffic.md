# Watch the traffic of a fleet

Use this page to see how the calls of all your sipnab instances are doing: how many got
an answer, how long the setup took, and how good the audio was. One command shows
the numbers, and another tells you which member became worse than before.

**Words on this page.** A *member* is one running sipnab. The *center* is the sipnab
that the members report to. A *rollup* is the sum of one minute of calls on one
member. The [glossary](glossary.md) explains the columns: ASR and NER are answer
rates, from 0 to 1, and MOS is a score for audio quality, from 1 to about 4.5.

## Try it on one machine

This goes on from [Try it on one machine](fleet-center.md#try-it-on-one-machine) for the
center. A member sends rollups without any setting. Leave the member running for two
minutes, and ask from the third terminal:

```bash
sipnab fleet traffic --center center.toml --group-by response_class
```

```text
Traffic from 2026-12-28T13:34:54Z to 2026-12-28T14:34:54Z: 1 member(s), 1 rollup(s), 0 capture drop(s)
response_class  calls  asr  ner  acd_s  setup_p50_ms  mos_p50  loss_pct
4xx             2      0.0  0.5  -      -             -        -
2xx             1      1.0  1.0  17.91  3000          -        -
5xx             1      0.0  0.0  -      -             -        -
6xx             1      0.0  1.0  -      -             -        -
(total)         5      0.2  0.6  17.91  3000          -        -
```

One of the five calls got an answer, so `asr` is `0.2`. A dash means that there is
nothing to measure: this sample has no audio.

## What the numbers are

Each member sends the center one rollup per interval: the calls that ended
in it, counted by next hop, To domain, response class and codec, with their
answer rate, setup time, MOS, loss and findings. The center sums the rollups
of every member, so an operator asks one place how the whole fleet's traffic
is doing, and which member moved against its own past, without asking any
member. A rollup holds counts only: no number, URI or Call-ID.

The outputs below come from a run on 2026-12-18 on one host, with a
development build after 0.5.298: a center on `127.0.0.1:18444` with the
history store, `edge-a` reading
[`tests/pcap-samples/sip-rtp-g711.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-rtp-g711.pcap)
and `edge-b` reading
[`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap).
Release 0.5.299, run the same way later that day, printed the same counts
and rows. Only the times differ.

## Before you start sending rollups

- **A center with the history store.** A build with the `fleet-store`
  feature, which the release builds carry. A center without it takes
  rollups, and its traffic and alert routes answer `501`. Upgrade the
  center before the members: an older center refuses a rollup with `400`,
  and the member moves that delivery to `failed/` in its spool.
- **A fleet member that already reports heartbeats**, as
  [Make an instance a fleet member](fleet-center.md#step-3-make-an-instance-a-fleet-member) sets up.
  A member of this release sends rollups by default. It needs no spool key:
  a rollup holds no personal data, and waits in the spool in clear, like a
  heartbeat.
- **A token of scope `inventory`** for the operator who reads the traffic,
  as
  [step 2 of the setup](fleet-center.md#step-2-mint-a-token-for-each-member-and-for-each-reader) mints.
- **Other systems.** Nothing changes on OpenSIPS, Kamailio, Homer or any HEP
  collector. The member uses the connection to the center that its
  heartbeats already use.

## Steps to send rollups

1. **[member]** Choose the interval, or keep the default of 60 seconds.
   `rollup_secs = 0` sends none; at most 3600:

   ```toml
   [fleet]
   rollup_secs = 60
   ```

   The member's start line names it:

   ```text
   INFO sipnab::app::fleet_member: fleet member reporting to https://127.0.0.1:18444/ every 5 s, spool '/var/lib/sipnab/fleet-spool', call records: none, rollups: every 60 s
   ```

2. **[center]** Choose how long the center keeps rollups:
   `--rollups-retention-days` on `sipnab fleet serve`, default 15, from 1 to
   400. Call records keep `--calls-retention-days`; each class goes at its
   own age.

3. **[operator]** Write a center file: a hosts file with one `[[host]]`, the
   center, and the `inventory` token's file:

   ```toml
   [[host]]
   name = "center"
   url = "https://center.example.net:8444"
   token_file = "/etc/sipnab/fleet-reader.token"
   ```

4. **[operator]** Ask for the traffic. `--group-by` takes `member`, `time`,
   `next_hop`, `to_domain`, `response_class` and `codec`, comma-separated:

   ```bash
   sipnab fleet traffic --center /etc/sipnab/center.toml --group-by member,response_class
   ```

   ```text
   Traffic from 2026-12-17T23:24:05Z to 2026-12-18T00:24:05Z: 2 member(s), 2 rollup(s), 0 capture drop(s)
   member   response_class  calls  asr    ner    acd_s   setup_p50_ms  mos_p50  loss_pct
   edge-b   4xx             2      0.0    0.5    -       -             -        -
   edge-a   2xx             1      1.0    1.0    8.499   100           4.4      0.0
   edge-b   2xx             1      1.0    1.0    17.91   3000          -        -
   edge-b   5xx             1      0.0    0.0    -       -             -        -
   edge-b   6xx             1      0.0    1.0    -       -             -        -
   (total)                  6      0.333  0.667  13.205  100           4.4      0.0
   ```

   - The window is the last hour unless `--from` and `--to` name another,
     at most 31 days. A rollup is in it by the start of its interval, on
     the member's clock.
   - `--member` keeps one member. `--step-secs` (default 3600, `DEFAULT_STEP_SECS`) is the
     width of a `time` group. `--limit` (default 100, `DEFAULT_GROUPS`; at most 1000) keeps
     the groups with the most calls and sums the rest into one `(other)`
     line.
   - `--json` prints the center's answer, `GET /v1/fleet/traffic`, as it
     came.

5. **[operator]** Ask what the alert rules find now:

   ```bash
   sipnab fleet alerts --center /etc/sipnab/center.toml
   ```

   ```text
   Alerts at 2026-12-18T00:24:05Z: 0
   ```

   The command exits `1` when a rule fired, so a cron job or a monitoring
   check can run it. `--recent-mins` (default 15, `DEFAULT_RECENT_MINS`) is
   the window that ends now, and `--baseline-hours` (default 6,
   `DEFAULT_BASELINE_HOURS`) the window before it:

   | Rule | Fires when |
   |---|---|
   | `member_silent` | The center counts the member silent, as `GET /v1/fleet/members` does |
   | `identity_conflict` | The member's records changed stream 3 times (`CONFLICT_SWITCHES`) within 3 of its heartbeat intervals (`CONFLICT_INTERVALS`): two processes may share its token |
   | `clock_skew` | The member's clock is more than 60 s (`CLOCK_SKEW_SECS`) from the center's |
   | `token_expiring` | The member's report token expires within 7 days (`TOKEN_EXPIRING_DAYS`), or has expired |
   | `asr_drop` | The member's recent ASR is more than 0.10 below its baseline's, with at least 20 recent (`MIN_RECENT_CALLS`) and 100 baseline (`MIN_BASELINE_CALLS`) calls |
   | `mos_drop` | Its recent median MOS is more than 0.3 below its baseline's, with at least 20 recent and 100 baseline scored calls |
   | `drops_rising` | Its recent capture drops a second are at least twice its baseline's, with at least 100 recent drops (`MIN_RECENT_DROPS`) |
   | `member_expired` | The center forgot the member in the last 15 minutes, not heard for `--forget-after-days` |
   | `version_split` | The members that are not silent run more than one build: version and commit |
   | `center_degraded` | The center cannot write its store and refuses what members send |

   The center also evaluates these rules itself every minute. It logs an
   alert that starts at WARN, and one that ends at INFO, one line per rule. It
   shows `since` on each alert in this answer, and counts the alerts by rule
   in `sipnab_fleet_center_alerts_firing`
   ([Watch the center](fleet-center.md#watch-the-center)).

6. **[MCP client]** To ask over MCP, name the center file in the
   configuration of the sipnab that serves MCP, turn the tools on, and
   restart it. The tools `fleet_traffic` and `fleet_alerts` return the
   center's answers, with member and packet text fenced as on every tool
   that returns capture text
   ([Untrusted capture text](mcp-protocol.md#untrusted-capture-text)).
   `mcp_tools` is from 0.5.303 on; in 0.5.302 `center_file` alone turns the
   tools on. With `mcp_tools` on, every MCP token of scope `read`
   reads the fleet's traffic and alerts through the center file's token, so
   mint that token with `--token-members` when the MCP callers should see
   some members only:

   ```toml
   [fleet]
   center_file = "/etc/sipnab/center.toml"
   mcp_tools = true
   ```

## Verify the rollups arrive

- **[center]** `GET /v1/fleet/traffic` counts the rollups it read, and
  `complete` is `true` when it read every file of rollups:

  ```bash
  curl -s -H "Authorization: Bearer $(cat /etc/sipnab/fleet-reader.token)" \
    "https://center.example.net:8444/v1/fleet/traffic?group_by=member" \
    | jq -c '{members, rollups, complete, total: .total.calls}'
  ```

  ```text
  {"members":2,"rollups":2,"complete":true,"total":6}
  ```

- **[center]** Its log counts what it filed. Call records and rollups go into
  the history store together:

  ```text
  INFO sipnab::app::fleet_center: fleet center: filed 2 call record(s) and rollup(s) in 1 file(s) of the history store; 0 were in it already
  ```

- **[member]** The rollups equal the member's own count. The calls of
  `GET /v1/aggregate?by=response_code` on the member, by class, equal its
  groups of `--group-by member,response_class`.

## What rollups cover and what they do not

- A member counts each `INVITE` dialog once, when it has ended and stood
  unchanged for 5 seconds, in the interval it settled in. An interval
  with no call and no capture drop sends nothing. From 0.5.302 on, a member
  that stops sends its open interval as it stands.
- One rollup holds at most 100 buckets (`MAX_BUCKETS`). One bucket whose values
  are all `(other)` sums the calls past them. The member cuts a value longer
  than 128 bytes (`MAX_VALUE_BYTES`). A call with no codec, or no answer, is `(none)`.
- A SIP sender writes the `To` host, so the member writes U+FFFD in place of
  each control character in a value, and the center refuses a rollup with
  one. `sipnab fleet inventory`, `traffic`, `alerts` and `correlated` print
  each control character in what a member sent as U+FFFD too.
- Setup time and MOS count in fixed bins, so the rollups of many
  members and intervals sum without loss. A percentile is the upper bound of
  its bin. A setup time past 30 seconds counts in `over_max`.
- Size, measured on 2026-12-18 on the code of release 0.5.299: a rollup of
  the two buckets in
  `a_rollups_bytes_per_member_per_day_are_measured`
  ([`tests/fleet_rollups_test.rs`](https://github.com/NormB/sipnab/blob/main/tests/fleet_rollups_test.rs)) is 640 bytes of JSON. At one rollup a
  minute that is 921,600 bytes per member per day, and 1.84 GB a day for
  2,000 members, about 21 kB a second at the center. The largest rollup, 100
  full buckets and `(other)`, is 132,197 bytes
  (`edge_the_largest_rollup_line_is_measured`): 190 MB per member per day.
- The center keeps the rollups at the members' interval for
  `--rollups-retention-days`. It does not yet sum them into hourly rollups
  for a longer keep.
- The `intake.call_records` of `GET /v1/fleet/members` counts the rollups
  that wait in the intake for filing too.
- No Prometheus series, TUI view or configuration-drift rule reads the
  rollups yet.

## Troubleshoot rollups

- **`total.calls` stays at 0.** Check the member's start line: it says
  `rollups: off` when `[fleet] rollup_secs = 0`. A member sends a rollup only
  after its interval ends and its calls have settled, up to a minute and 10
  seconds at the default interval.
- **`answered 501`** from `sipnab fleet traffic` or `sipnab fleet alerts`.
  The center has no history store. Run a build with the `fleet-store`
  feature.
- **`answered 401`.** The center file's token is not of scope `inventory`,
  `full`, `actions` or `admin`, or another key minted it. Mint one
  with the center's key.
- **`names 2 [[host]] tables; it names the one center`.** A center file
  names exactly one host, the center. Remove the others.
- **The MCP tools answer `no fleet center`.** The sipnab that serves MCP has
  no `[fleet] center_file`, or, from 0.5.303 on, `[fleet] mcp_tools` is not
  `true`. Set both and restart.
- **`complete` is `false`.** The center could not read a file of rollups,
  or the window ruled in more than the 4,096 files one question opens. A
  file the center could not read is in `refused`, with the reason;
  [Verify the history store](fleet-store.md#verify-the-history-store) with
  `--class rollups` checks every file. `files_not_read` counts the files past
  the cap: the last two days take up to 2,880 files at the default
  `--calls-flush-secs 60`, and, from 0.5.303 on, the center compacts each
  earlier day into a few ([The files of the history store](fleet-history.md#the-files-of-the-history-store)).
  Ask for a shorter window until the compaction has caught up.

## Next

- [Find a call across a fleet](fleet-calls.md)
- [Watch the center](fleet-center.md#watch-the-center)
