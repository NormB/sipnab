# API routes for calls and streams

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page to look up the routes that return calls and audio streams: lists of
them, everything about one call, and audio while a call goes on. In these routes a
dialog is one SIP conversation, usually one leg of a call.

The examples use the server of [Start sipnab with the API](rest-api.md#start-sipnab-with-the-api):
its address, its certificate in `tls/ca.pem`, and the key in `$SIPNAB_API_KEY`. In a
path, `:call_id` stands for the Call-ID of a call.

The examples in Python, Go and JavaScript are the core of complete programs in
[`clients/`](../clients/). The programs read the address from `SIPNAB_URL` and the
key from `SIPNAB_API_KEY`. A program for one call or one stream takes the
Call-ID or the SSRC as its first argument.

## Lists of dialogs

### GET /v1/dialogs

List all tracked SIP dialogs with optional filtering and pagination.

**Query parameters:**

| Parameter | Type   | Default | Description |
|-----------|--------|---------|-------------|
| `state`   | string | --      | Filter by dialog state (`Trying`, `Ringing`, `InCall`, `Completed`, `Failed`, `Canceled`, `Redirected`, `Registered`, `Expired`, `Pending`, `Active`, `Terminated`, `Transferring`) |
| `from`    | string | --      | Filter by From user (regex pattern). sipnab ignores a pattern that is not a valid regular expression: the page is the one you get without `from`. Check the `total` against a run without it |
| `filter`  | string | --      | A [filter DSL](filter-dsl.md) expression, the language `--filter` and the TUI filter dialog use, for example `method == INVITE` or `rtp.loss > 2.0`, or a [named alias](filter-dsl.md#named-aliases) such as `problems` or `slow-setup`. A value may be bare or quoted, so `method == 'INVITE'` is the same filter. URL-encode it. A value that is neither is a `400` naming the position, never an unfiltered page. ANDed with `state` and `from` |
| `named`   | string | --      | The name of one [`[filters]` entry](filter-dsl.md#named-filters) or named alias, in place of `filter`: `named=sales` selects what `filter=@sales` selects, with or without a leading `@`. [`GET /v1/filters`](#get-v1filters) lists the entries. `filter` and `named` together are a `400`, and so is a name nothing defines; its detail lists the defined names |
| `limit`   | int    | 50      | Maximum results. Ceiling is `--api-max-rows` (1000 by default), not a fixed limit |
| `offset`  | int    | 0       | Pagination offset |
| `after`   | string | --      | Only dialogs whose first message is at or after this [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) instant, for example `2026-09-15T12:00:00Z`. An instant that does not parse is a `400` |
| `before`  | string | --      | Only dialogs whose first message is strictly before this RFC 3339 instant. With `after` it forms the half-open window `[after, before)`, the window the MCP `search_by_time` tool uses, so consecutive windows never count a dialog twice. An instant that does not parse is a `400` |

`state`, `from`, `filter` (or `named`), `after` and `before` combine with AND. `total`
counts the dialogs that pass all of them, before `offset` and `limit` page them.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs?state=Failed&limit=10" | jq .
```

**Filter aliases:** `filter` accepts the named aliases that `--filter` and the
MCP `filter` argument accept.

- It expands each one to the same expression with the same thresholds.
- Those are the thresholds the server's flags, such as `--pdd-threshold`, and
  its config file set.
- `filter=problems` and
  `filter=<the problems expansion>` return the same dialogs.
- The same rule applies
  to `filter` on `/v1/aggregate`, `/v1/dialogs/rates` and `/v1/talkers`.

Take [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap), served with
`sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --api 127.0.0.1:8080 --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem`.
Against it, the alias selects the four failed calls out of five dialogs:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs?filter=problems" |
  jq '{total, dialogs: [.dialogs[] | {call_id, state, final_status_code}]}'
```

```json
{
  "total": 4,
  "dialogs": [
    {
      "call_id": "busy-3a2b1c@192.0.2.30",
      "state": "Failed",
      "final_status_code": 486
    },
    {
      "call_id": "decline-7c6d5e@198.51.100.30",
      "state": "Failed",
      "final_status_code": 603
    },
    {
      "call_id": "notfound-1b2c3d@203.0.113.30",
      "state": "Failed",
      "final_status_code": 404
    },
    {
      "call_id": "unavail-4e5f60@192.0.2.50",
      "state": "Failed",
      "final_status_code": 503
    }
  ]
}
```

A [named filter](filter-dsl.md#named-filters) from the run's `[filters]`
table is `filter=@name` (`%40name` when encoded). A name the run does not
define is a `400` that lists the names it does.

sipnab parses a name that is not an alias as an expression, and it fails as
one. So a misspelled alias is a `400` that names the text. `filter=slow_setup` (underscore
instead of hyphen) answers:

```text
filter: unexpected input at position 0: 'slow_setup'
  slow_setup
  ^
valid operators: ==, !=, <=, >=, <, >, =~ (regex), in_subnet (CIDR)
see docs/filter-dsl.md for fields, values, and diagnostic aliases
```

Count the INVITE dialogs. `-G` with `--data-urlencode` encodes the expression
into the query string:

```bash
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs" \
  --data-urlencode "filter=method == 'INVITE'" | jq '.total'
```

List when each dialog in one ten-second window opened:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs?after=2016-05-18T18:23:10Z&before=2016-05-18T18:23:20Z" \
  | jq '[.dialogs[].created_at]'
```

Run them against a server reading [`tests/pcap-samples/b2bua-asterisk.pcapng`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/b2bua-asterisk.pcapng).

- The first prints `2`.
- The second prints the seven instants between 18:23:11 and
  18:23:17.

<details>
<summary>The same in Python, Go and JavaScript</summary>

**Python:**

<!-- snippet: clients/python/list_dialogs.py#list-dialogs -->
```python
query = urlencode({"state": "Failed", "limit": 10})
req = Request(
    f"{BASE}/v1/dialogs?{query}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    data = json.load(resp)
for d in data["dialogs"]:
    print(f"{d['call_id']}: {d['state']} ({d['msg_count']} msgs)")
```

**Go:**

<!-- snippet: clients/go/list-dialogs/main.go#list-dialogs -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/dialogs?state=Failed&limit=10", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/dialogs: %s", resp.Status)
}

var result struct {
	Dialogs []struct {
		CallID   string `json:"call_id"`
		State    string `json:"state"`
		MsgCount int    `json:"msg_count"`
	} `json:"dialogs"`
	Total int `json:"total"`
}
if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
	return err
}
for _, d := range result.Dialogs {
	fmt.Printf("%s: %s (%d msgs)\n", d.CallID, d.State, d.MsgCount)
}
fmt.Printf("%d dialogs (%d total)\n", len(result.Dialogs), result.Total)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/list-dialogs.mjs#list-dialogs -->
```javascript
const resp = await fetch(`${base}/v1/dialogs?state=Failed&limit=10`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/dialogs: ${resp.status} ${resp.statusText}`);
const { dialogs, total } = await resp.json();
dialogs.forEach(d => console.log(`${d.call_id}: ${d.state}`));
console.log(`${dialogs.length} dialogs (${total} total)`);
```

</details>

**Response:**

```json
{
  "schema_version": 1,
  "total": 47,
  "by_method": [
    { "method": "INVITE", "count": 41 },
    { "method": "REGISTER", "count": 6 }
  ],
  "offset": 0,
  "limit": 10,
  "dialogs": [
    {
      "call_id": "12013223@203.0.113.195",
      "from_user": "alice",
      "to_user": "bob",
      "state": "Failed",
      "method": "INVITE",
      "final_status_code": 486,
      "duration_sec": 0.0,
      "msg_count": 4,
      "timing": {
        "pdd_ms": 847,
        "setup_ms": null,
        "retransmits": 2,
        "duration_ms": null
      },
      "created_at": "2026-04-13T10:30:00Z",
      "updated_at": "2026-04-13T10:30:03Z",
      "latest_message_at": "2026-04-13T10:30:03Z",
      "earliest_message_at": "2026-04-13T10:30:00Z",
      "frame": "capture.pcap#41@6f3a1c02b8d4e795"
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`by_method` splits `total` by the method that opened each dialog.**

- It covers the filtered set rather than the page.
- It leads with the most frequent method.
- On a capture with OPTIONS keepalives, OPTIONS dialogs can outnumber the
  calls. Read `by_method` before the rows, then narrow with
  `filter=method == 'INVITE'` if you want the calls only.

The MCP `list_dialogs` and
`find_problems` tools return the same breakdown beside their own
`total_matched`, from the same derivation.

`frame` identifies the frame the dialog opened in, as
`<source>#<ordinal>@<digest>`. It holds:

- the capture it came from,
- the frame's position within that file,
- a digest of the frame's bytes.

The ordinal is per source file.

- So a frame keeps the same pointer whether sipnab read it on its own,
  from a directory, or as one of a glob.
- That is what makes it usable for
  comparing two runs over the same capture.

Follow one with `sipnab --show-frame`:

```bash
sipnab --show-frame 'capture.pcap#41@6f3a1c02b8d4e795'
```

The digest lets it tell you when the pointer no longer means what it
meant.

- A capture rotated, truncated or recompressed since the run yields a
  mismatch.
- Then `--show-frame` **refuses**. It does not print whatever now sits
  at that position.
- Nothing goes to stdout. So nobody can mistake a hexdump
  for an answer.
- The short form `capture.pcap#41` is what a human types. It
  prints the frame and labels it `UNVERIFIED`, because there is nothing to check
  it against.

The key is absent, not null, when the dialog has no frame. Live capture has no
file to point back into. Absent means unknown. A `frame` that is present is
always a real pointer.

A list row's `timing` carries exactly four keys, always all four.

- `pdd_ms`, `setup_ms` and `duration_ms` read **`null`** where the dialog never reached the
  message that sets them.
- `retransmits` is a plain count.

That inverts a page down.

- The single-dialog document's `timing` carries six keys. It drops the ones
  it has no value for.
- So the same idea reads as `null` here and as an absent key
  there.

Four list-row keys drop out rather than reading null:

- `frame` (above).
- `final_status_code`. It is absent, never a zero, while the dialog's INVITE, or the
  request that opened a dialog without one, has no final response.
- `input_origin`: `wire`, `hep` or `uprobe`. It names the capture
  source that delivered the message that OPENED the dialog.
  - It is the source of the first message, as `frame` is, even when one
    process captures from an interface and a HEP mirror at once.
- `tags`: the labels `--tag` gave this run's dialogs, absent when the run set
  none.

`updated_at` is the timestamp of the message processed last,
`latest_message_at` the newest timestamp among the dialog's messages, and
`earliest_message_at` the oldest. `duration_sec` runs from
`earliest_message_at` to `latest_message_at`. They differ from `created_at`
and `updated_at` only when sipnab read an older-stamped message after a newer
one, as on an `-I` set whose files overlap in time. [Which dialog time to read](output-formats.md#which-dialog-time-to-read-updated_at-or-latest_message_at)
says which to use for what.

The list rows carry `from_user`/`to_user`. The single-dialog and report
endpoints below carry `from`/`to` instead. A client that walks the list and
then fetches a dialog reads both spellings.

### GET /v1/dialogs/tail

The dialogs that changed since your last poll. This is cursor-based change tracking.

- It is the pattern a monitoring system reaches for.
- The `/v1/dialogs`
  offset pagination cannot express it.
- It is the same question the MCP `tail_dialogs` tool
  answers.

**Query parameters:**

- `since` (optional) — the previous response's `next_cursor`, passed back
  verbatim. The route returns only dialogs changed after it. Omit it on the
  first poll. A `v2:` cursor without a whole number, a cursor version this
  sipnab does not read, or a version-1 cursor whose timestamp half is not
  [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) is a `400`.
- `limit` (optional) — the most rows to return, clamped to the server's row cap.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs/tail" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "dialogs": [
    { "call_id": "a@example.com", "state": "InCall", "updated_at": "2026-09-15T12:00:03Z" }
  ],
  "returned": 1,
  "next_cursor": "v2:42",
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**The rows are the same summaries `/v1/dialogs` returns,** in the order they
changed.

- Pass `next_cursor` back as `since` on the next poll. Only later changes come
  back.
- `next_cursor` is `v2:<N>`, the number of the last change on the page. The
  store numbers every message it processes for a dialog, one above the last,
  so a dialog that changes after the cursor comes back even when its new
  message carries a timestamp older than every row the cursor saw.
- Each number belongs to one change of one dialog, so a page boundary neither
  repeats nor skips a row.
- A version-1 cursor, `<RFC 3339>|<Call-ID>`, from an earlier sipnab still
  works: it returns dialogs updated after that instant, and the page hands
  back a `v2:` cursor.
- `next_cursor` is null when nothing changed.

See [Follow changes with a tail cursor](output-formats.md#follow-changes-with-a-tail-cursor).

### Select dialogs with a named filter

Write a filter once in the config file and use it by name from a REST client
or an MCP agent, instead of sending the whole expression with every request.

**Prerequisites.**

- sipnab: a build with the `api` feature, which the release packages carry,
  started with `--api` and a key, and a config file with a
  [`[filters]`](config-reference.md#filters) table. sipnab reads the table
  when it starts; a change to the file takes effect at the next start.
- Nothing changes on any other system.

This example's `sipnab.toml`:

```toml
[filters]
lab-net    = "src.ip in_subnet '192.0.2.0/24'"
lab-failed = "@lab-net AND state == 'Failed'"
```

**Steps.**

1. Start sipnab with the config file. This example reads
   [`tests/pcap-samples/sip-problem-call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap):

   ```bash
   sipnab -N -I tests/pcap-samples/sip-problem-call.pcap --config sipnab.toml --api 127.0.0.1:8080 \
     --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem \
     --api-key "$SIPNAB_API_KEY" --no-cli-print --quiet
   ```

2. In a second shell, list the names, then select dialogs by one of them:

   ```bash
   # Run all of these, in order.
   curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters | jq -c '[.filters[].name]'
   curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs?named=lab-failed" | jq -c '{total, ids: [.dialogs[].call_id]}'
   ```

**Verify.** The list names both entries, and `named=lab-failed` selects the
two failed calls from `192.0.2.0/24`:

```text
["lab-failed","lab-net"]
{"total":2,"ids":["busy-3a2b1c@192.0.2.30","unavail-4e5f60@192.0.2.50"]}
```

`filter=%40lab-failed` (the expression `@lab-failed`) selects the same two
dialogs. The same `named` parameter works on `/v1/aggregate`,
`/v1/dialogs/rates` and `/v1/talkers`.

**Troubleshoot.**

- **`400` with `named: '@lab-busy' is not a defined filter`.** The config
  defines no entry of that name. The detail lists the names it does define:

  ```text
  named: '@lab-busy' is not a defined filter. Defined in [filters]: lab-failed, lab-net. Built-in aliases: problems, slow-setup, short-calls, one-way, nat-issues, codec-asym, ptime-asym, payload-asym, duration-asym, late-media
  ```

- **`400` with `` `filter` and `named` are alternatives ``.** The request
  gave both. Give one, or write the name into the expression:
  `filter=@lab-failed AND response_code == 486`.
- **`GET /v1/filters` lists nothing.** The run did not read the file: check
  the `--config` path, and that the table's heading reads `[filters]`.
- **sipnab does not start, naming a `[filters]` entry.** The table has a bad
  name, a reference to an undefined name, a loop or an expression that does
  not parse. [`[filters]`](config-reference.md#filters) lists what sipnab
  refuses.

### Check a filter expression before using it

Find out whether an expression compiles, and where it stops when it does not,
before using it on `/v1/dialogs` or in a dashboard.

**Prerequisites.** The ones for
[Select dialogs with a named filter](#select-dialogs-with-a-named-filter). Only
an expression that uses `@name` needs a `[filters]` table.

**Steps.** Send the expression with `curl -G --data-urlencode`, which encodes
its spaces, quotes and `=` signs:

```bash
# Run all of these, in order.
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters/validate --data-urlencode "expr=@lab-failed AND response_code == 486" | jq -c '{valid, position}'
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters/validate --data-urlencode "expr=state == Failed AND response_code = 486" | jq -c '{valid, position}'
```

**Verify.** The first expression compiles. The second stops at column 34,
the single `=`:

```text
{"valid":true,"position":null}
{"valid":false,"position":34}
```

**Troubleshoot.**

- **`400` with `expr: give the expression to validate`.** The request has no
  `expr` parameter.
- **`valid: false` and `position: null`.** The parser names no column: the
  expression is empty, it uses an `@name` nothing defines, it is past the
  depth or size limit, or the error is inside an alias or `@name` expansion.
  `error` says which.
- **The position differs from a byte offset.** It counts characters, not
  bytes, from 0, in the expression without its leading whitespace.

### GET /v1/filters

The [named filters](filter-dsl.md#named-filters) of this run: each
`[filters]` entry's name and its definition as the config file writes it.
The `named` parameter of `/v1/dialogs`, `/v1/aggregate`, `/v1/dialogs/rates`
and `/v1/talkers` takes one of these names, and a `filter` expression refers
to one as `@name`. The route takes no parameters and reads no dialog.

sipnab resolves the table when it starts. A name saved with `F2` in the
terminal UI of the same run joins the table at once, whether sipnab wrote it
to the config file or kept it for the session only, and the list, `named`
and `@name` take it from then on. An empty `filters` list means the run
defines none.
The MCP tool [`list_named_filters`](mcp-tools-signaling.md#list_named_filters)
returns the same answer.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "filters": [
    {
      "name": "lab-failed",
      "definition": "@lab-net AND state == 'Failed'"
    },
    {
      "name": "lab-net",
      "definition": "src.ip in_subnet '192.0.2.0/24'"
    }
  ]
}
```

### GET /v1/filters/validate

Compiles a filter expression the way every `filter` parameter compiles one,
with the same aliases, `@name` references and thresholds, and says whether it
compiled. It reads no dialog.

| Parameter | Meaning |
|-----------|---------|
| `expr` | The expression, percent-encoded. Required: without it the route answers `400` |

An expression that does not compile is still a `200`:

- `valid` is `false`.
- `error` holds the parser's message, the text a `filter` parameter's `400`
  carries after `filter: `.
- `position` is where the parser stopped: the 0-based character column in
  the expression with its leading and trailing whitespace removed, the
  number `error` prints after `at position`.

`position` is `null` when the expression compiled, when the parser names no
place (an empty expression, an undefined `@name`, a depth or size limit), and
when the error is inside the expansion of an alias or an `@name`, whose
columns are not columns of the text you sent. The MCP tool
[`validate_filter`](mcp-tools-signaling.md#validate_filter) reports the same
`position`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -G -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/filters/validate \
  --data-urlencode "expr=state == Failed AND response_code = 486" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "expr": "state == Failed AND response_code = 486",
  "valid": false,
  "error": "unexpected input at position 34: '='\n  state == Failed AND response_code = 486\n                                    ^\nvalid operators: ==, !=, <=, >=, <, >, =~ (regex), in_subnet (CIDR)\nsee docs/filter-dsl.md for fields, values, and diagnostic aliases",
  "position": 34
}
```

## One dialog

The Call-IDs in the commands are examples. A Call-ID that sipnab does not hold gives
`404`, so put one of yours in its place. With the sample file of Getting started, use
`1-1966@10.0.2.20`. For the audio, start sipnab with `--retain-audio` too.

### GET /v1/dialogs/:call_id

Get full details for a single dialog by Call-ID, including associated RTP streams and media diagnosis.

When a later call uses a Call-ID again, its `call_id` is `<Call-ID>;call=2`, and its `sip_call_id` is the Call-ID its messages carry. Ask for it by its `call_id`. The Call-ID alone names the oldest of them that sipnab still holds. See [When two calls use one Call-ID](vcon-deliver.md#when-two-calls-use-one-call-id).

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs/12013223@203.0.113.195" | jq .
```

<details>
<summary>The same in Python, Go and JavaScript</summary>

**Python:**

<!-- snippet: clients/python/get_dialog.py#get-dialog -->
```python
req = Request(
    f"{BASE}/v1/dialogs/{quote(CALL_ID, safe='')}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    dialog = json.load(resp)
# REST returns an aggregated dialog — `msg_count`, not the messages themselves.
print(f"State: {dialog['state']}, Messages: {dialog['msg_count']}")
```

**Go:**

<!-- snippet: clients/go/get-dialog/main.go#get-dialog -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/dialogs/"+url.PathEscape(callID), nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/dialogs/%s: %s", callID, resp.Status)
}

// REST returns an aggregated dialog: `msg_count`, not the messages themselves.
var dialog struct {
	State    string `json:"state"`
	MsgCount int    `json:"msg_count"`
}
if err := json.NewDecoder(resp.Body).Decode(&dialog); err != nil {
	return err
}
fmt.Printf("State: %s, Messages: %d\n", dialog.State, dialog.MsgCount)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/get-dialog.mjs#get-dialog -->
```javascript
const resp = await fetch(`${base}/v1/dialogs/${encodeURIComponent(callId)}`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/dialogs/${callId}: ${resp.status} ${resp.statusText}`);
const dialog = await resp.json();
console.log(`State: ${dialog.state}, Messages: ${dialog.msg_count}`);
```

</details>

**Response:**

```json
{
  "schema_version": 1,
  "call_id": "12013223@203.0.113.195",
  "from": "alice",
  "to": "bob",
  "from_display": "Alice Smith",
  "to_display": "Bob Jones",
  "state": "Completed",
  "final_status_code": 200,
  "final_status_reason": "OK",
  "method": "INVITE",
  "msg_count": 8,
  "duration_sec": 45.2,
  "timing": {
    "pdd_ms": 847,
    "setup_ms": 2134,
    "ring_ms": 1287,
    "trying_delay_ms": 12,
    "teardown_ms": 45,
    "retransmits": 0
  },
  "sdp_timeline": [
    {
      "timestamp": "2026-04-13T10:30:00Z",
      "direction": "offer",
      "codecs": ["PCMU", "PCMA", "telephone-event"],
      "media_addr": "192.0.2.1",
      "media_port": 10000,
      "mode": "sendrecv"
    },
    {
      "timestamp": "2026-04-13T10:30:02Z",
      "direction": "answer",
      "codecs": ["PCMU", "telephone-event"],
      "media_addr": "192.0.2.2",
      "media_port": 20000,
      "mode": "sendrecv"
    }
  ],
  "diagnosis": {
    "one_way_audio": false,
    "nat_mismatch": false,
    "no_media": false,
    "private_media_address": false,
    "hints": [
      "Asymmetric media may be due to comfort noise (42% CN frames)."
    ]
  },
  "streams": [
    {
      "schema_version": 1,
      "ssrc": "0x1a2b3c4d",
      "codec": "PCMU",
      "payload_type": 0,
      "src": "192.0.2.1:10000",
      "dst": "192.0.2.2:20000",
      "packets": 4820,
      "octets": 771200,
      "jitter_ms": 2.1,
      "loss_pct": 0.0,
      "orphaned": false,
      "associated_dialog": "12013223@203.0.113.195",
      "first_seen": "2026-04-13T10:30:02Z",
      "last_seen": "2026-04-13T10:30:47Z",
      "round_trip_ms": 96.0,
      "round_trip_source": "xr_voip_metrics",
      "quality_intervals": []
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

`quality_intervals` is empty above because the window has not closed yet. On a
call long enough to fill one, each entry carries:

- its own `mos`,
- its own `r_factor`,
- a three-state `verdict`: `acceptable`, `degraded`, or `not_scorable` for a
  codec with no published impairment value.

The stream-level MOS is a mean over
the whole call. It hides a burst shorter than the window. The
per-interval figures exist to show that burst.

- The window is five seconds by default.
- `--quality-interval` narrows it without shortening the hour of call time the
  trend covers.

`round_trip_ms` is the third of the three numbers that decide whether a call was
acceptable.

- It is the only one sipnab cannot measure for itself.
- A passive tap sees one point on the path, and a round trip is about two.
- Every figure here is an endpoint's. `round_trip_source` says which kind:

| `round_trip_source` | What it is |
|---|---|
| `xr_voip_metrics` | The reporting endpoint's own round trip between the two RTP interfaces, from an [RFC 3611](https://www.rfc-editor.org/rfc/rfc3611.html) XR block. This is the quantity [ITU-T G.114](https://www.itu.int/rec/T-REC-G.114) sets its guidance against. Accurate, and rare — most stacks never emit an XR |
| `sender_report_echo` | Derived from a receiver report's `LSR`/`DLSR` pair per [RFC 3550 section 6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1), anchored on when sipnab saw the report. The full round trip when the capture point sits with the sender of the SR, and a **lower bound** otherwise, because the leg beyond the tap is not in it. Available on almost every call |

**Both keys are absent when nobody reported a round trip.** That is not the
same as zero.

- A stream with clean jitter, no loss and no `round_trip_ms` is a
  stream with one unanswered question. It is not a healthy one.
- A call can be unusable on delay alone.

**Fields drop out rather than reading `null`.** The example above is a healthy,
answered call. So it shows the fields such a call has. Anything sipnab did not
find is **absent from the object**, not present with a null value:

- `tags` when empty,
- `from_display` / `to_display` when the headers carried no display name,
- `final_status_code` / `final_status_reason` when the dialog's INVITE, or the
  request that opened a dialog without one, had no final response,
- `signaling_diagnosis` when the signaling detections found
  nothing.

Decode into a type with optional fields. A strict decoder that requires every
key above rejects most real dialogs.

A failed call adds the `signaling_diagnosis` object. That is where the answer
to "why" lives:

```json
{
  "call_id": "abc123@203.0.113.195",
  "state": "Failed",
  "final_status_code": 408,
  "final_status_reason": "Request Timeout",
  "signaling_diagnosis": {
    "final_failure": {
      "code": 408,
      "reason_phrase": "Request Timeout",
      "reason_header": null,
      "warning": null,
      "evidence": [2]
    },
    "auth_loop": null,
    "retransmissions": { "method": "INVITE", "count": 7, "span_sec": 32.0, "evidence": [0, 1, 3], "icmp_cause": "port unreachable" },
    "ack_missing": null,
    "abandoned": null,
    "post_dial_delay": null,
    "registration_failure": null,
    "icmp_unreachable": {
      "description": "port unreachable",
      "icmp_type": 3,
      "icmp_code": 3,
      "unreachable_endpoint": "192.0.2.10:5060",
      "reported_by": "198.51.100.1",
      "method": "INVITE",
      "errors": 2,
      "truncated": true,
      "evidence": [0, 1]
    },
    "hints": [
      "Call failed: 408 Request Timeout.",
      "No response to INVITE: 7 transmissions over 32.0s with nothing received — and ICMP says why: port unreachable. The count is how hard the sender tried; the ICMP finding is the cause.",
      "ICMP port unreachable: the network could not deliver the INVITE sent to 192.0.2.10:5060 (2 times), reported by 198.51.100.1. The host answered, so it is reachable — nothing was listening on that port. Check the service and the address it binds, not the network."
    ]
  }
}
```

Inside `signaling_diagnosis` the convention inverts.

- The seven always-checked
  detections are present as `null` when they found nothing. So `null` there means
  "checked, nothing found".
- Two drop out entirely instead, because neither can run
  on every capture:
  - `icmp_unreachable` needs a capture that holds ICMP at all.
  - `source_disagreement` needs a run reading from two capture sources that both
    carried the call.

[Output Formats](output-formats.md#one-object-per-dialog) covers every field
and the detection threshold behind each.

**Additional dialog fields:**

- **`final_status_code` / `final_status_reason`** -- the final response to the dialog's INVITE.
  - In a dialog without one, it is the final response to the `REGISTER`, `PUBLISH`, `SUBSCRIBE`, `MESSAGE` or `OPTIONS` that opened it.
  - Responses to other methods in the dialog (BYE, CANCEL, NOTIFY) do not count.
  - `signaling_diagnosis.final_failure.code` also carries the status for any dialog.
- **`forked_answers`** -- the `To` tag of each later leg that answered a forked INVITE `2xx`, in arrival order.
  - It is absent on a call that one leg answered.
- **`diagnosis`** -- Four booleans and a `hints` array, all five always present.
  - `one_way_audio`, `nat_mismatch` and `no_media` each name a media fault.
  - `private_media_address` is a warning rather than a fault.
    - The SDP `c=` line offered an [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html) or link-local address to a peer that is not itself private.
    - That stays correct inside one LAN.
    - It also stays correct behind an SBC or media proxy that rewrites the SDP downstream.
  - Three further keys drop out rather than reading null:
    - `amplitude`, what the audio itself held. It is present only on a run with `--retain-audio`.
    - `stun_sdp_mismatch`, the STUN evidence that settles `private_media_address`. It is absent on a capture holding no STUN.
    - `media_relay`, the TURN relay this call's media crossed. It is absent on a capture holding no relay.
  - [Output Formats](output-formats.md#stun-evidence-inside-the-media-diagnosis) covers both field by field.
- **`diagnosis.hints`** -- Free-text diagnostic strings from the media analyzer. Empty array when the analyzer found nothing. They cover:
  - one-way audio,
  - NAT mismatch (SDP `c=` address vs. actual RTP source),
  - comfort-noise asymmetry (shown in the example above),
  - codec / payload-type / ptime / duration asymmetry,
  - late media.
- **STIR/SHAKEN** -- With `--stir-shaken` active (requires the `tls` build feature), sipnab writes these to the capture log:
  - the attestation level,
  - orig/dest TNs,
  - verification status.

  That status is `NotChecked` or `Expired` and never anything stronger.

  - sipnab decodes the PASSporT but does not fetch the referenced certificate.
  - So it checks no signature.
  - The attestation remains the originator's claim rather than a confirmed fact.

  They are **not** part of the REST dialog JSON.

  - There is no `stir_shaken` field.
  - The results do not appear in `diagnosis.hints`.

  sipnab marks a token `Expired` per [RFC 8224 section 6.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2), Step 4, in one case. That is when its `iat` (issued-at) claim sits more than 60 seconds from the **capture timestamp of the packet that carried it**.

  - It is not measured from the time you run the analysis.
  - A capture you read a year later still reports which tokens were fresh on the wire.

Returns `404` if the Call-ID is not found.

### GET /v1/dialogs/:call_id/report

Get a structured call diagnosis report for a dialog in JSON format. It includes:

- transaction timing,
- media quality,
- one-way audio detection,
- NAT mismatch analysis,
- SDP timeline.

On a call that said why it ended, the report also carries a `termination`
object. It holds `cause_code`, `cause_text`, `protocol`, `source_header` and
`frame_ref`.

- It comes from the same assembler as the MCP answer. So this route
  and `get_dialog_report` cannot report different causes for one call.
- The field reference is in [Why the call ended](mcp-tools-core.md#why-the-call-ended).
- sipnab omits the block, and never sends `null`, when nothing on the wire named a cause.

**Query parameter:**

| Name | Legal values | If omitted |
|---|---|---|
| `format` | `json`, or `mermaid` for the call's ladder as a Mermaid `sequenceDiagram` in `text/plain`, the diagram `--export-mermaid` prints (from 0.6.5 on). Anything else is a `400`. | `json` |

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs/12013223@203.0.113.195/report" | jq .
```

<details>
<summary>The same in Python, Go and JavaScript</summary>

**Python:**

<!-- snippet: clients/python/dialog_report.py#dialog-report -->
```python
req = Request(
    f"{BASE}/v1/dialogs/{quote(CALL_ID, safe='')}/report",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    report = json.load(resp)
# `diagnosis` carries four booleans plus `hints` — there is no `summary` field.
hints = report["diagnosis"]["hints"]
print(f"Diagnosis: {'; '.join(hints) if hints else 'no issues detected'}")
```

**Go:**

<!-- snippet: clients/go/dialog-report/main.go#dialog-report -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/dialogs/"+url.PathEscape(callID)+"/report", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/dialogs/%s/report: %s", callID, resp.Status)
}

// `diagnosis` carries four booleans plus `hints`; there is no `summary` field.
var report struct {
	Diagnosis struct {
		Hints []string `json:"hints"`
	} `json:"diagnosis"`
}
if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
	return err
}
if hints := report.Diagnosis.Hints; len(hints) > 0 {
	fmt.Println("Diagnosis: " + strings.Join(hints, "; "))
} else {
	fmt.Println("Diagnosis: no issues detected")
}
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/dialog-report.mjs#dialog-report -->
```javascript
const resp = await fetch(`${base}/v1/dialogs/${encodeURIComponent(callId)}/report`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/dialogs/${callId}/report: ${resp.status} ${resp.statusText}`);
const report = await resp.json();
console.log(JSON.stringify(report, null, 2));
```

</details>

**Response:**

This endpoint returns **exactly the same document shape as
`GET /v1/dialogs/{call_id}`**. For the text and Markdown report layouts, use
the MCP `get_dialog_report` tool or the CLI `--call-report`.

```json
{
  "schema_version": 1,
  "call_id": "12013223@203.0.113.195",
  "from": "alice",
  "to": "bob",
  "state": "Completed",
  "method": "INVITE",
  "msg_count": 8,
  "duration_sec": 45.2,
  "timing": {
    "pdd_ms": 847,
    "setup_ms": 2134,
    "ring_ms": 1287,
    "trying_delay_ms": 12,
    "teardown_ms": 45,
    "retransmits": 0
  },
  "sdp_timeline": [],
  "diagnosis": {
    "one_way_audio": false,
    "nat_mismatch": false,
    "no_media": false,
    "private_media_address": false,
    "hints": []
  },
  "streams": [],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

For a call with negotiated media, `sdp_timeline[]` and `streams[]` carry the
same objects shown in the `GET /v1/dialogs/{call_id}` example above.

Optional fields drop out entirely when absent. They never appear as `null`. These are
`from`, `to`, `from_display`, `to_display`, `tags`, and per-timing values.

Returns `404` if the Call-ID is not found.

### GET /v1/dialogs/:call_id/correlated

The other legs of this call across a B2BUA, SBC or PBX, each with the strategy
that matched it. With this, a program can stitch a carrier call back together.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/a1b2c3%40example.com/correlated | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "source_call_id": "a1b2c3@example.com",
  "legs": [
    {
      "call_id": "d4e5f6@sbc.example.com",
      "score": 100,
      "strategy": "session_id",
      "method": "header",
      "identifier_match": true,
      "observed_gap_ms": null,
      "th_callid": null
    }
  ],
  "total_matched": 1,
  "heuristic_only": false,
  "th_callid": null,
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`strategy` names how each leg matched, and `identifier_match` says whether to
trust it.**

- `session_id` ([RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html)) and `x_call_id` compared identifiers built
  to cross a B2BUA.
- `timing_heuristic` is a guess from matching endpoints and a
  close creation time.
  - `observed_gap_ms` carries the gap it saw, so a reader
    can judge it.
  - A 15 ms gap on a quiet box and a 1,900 ms gap on a busy SBC score
    the same. They mean different things.
- `heuristic_only` is true when every leg is
  such a guess.
- `th_callid_decoded` joined an OpenSIPS `topology_hiding("C")` leg by
  decoding its Call-ID with the configured secret, and `th_callid_mapping`
  joined one because an OpenSIPS `E_SIPNAB_TH_MAP` event named both legs. See
  [Calls through topology hiding](opensips-sipnab.md#calls-through-topology-hiding).

`method` says what sipnab compared the legs on: `decoded`, `mapping` (an
`E_SIPNAB_TH_MAP` event), `header` (a SIP header both carry), `sdp` (the SDP
origin) or `timing` (the guess).

`th_callid` has a value only for the callee-side leg of an OpenSIPS
topology-hiding call: `decoded`, `no_secret`, `undecodable`, `unmatched`,
`mapped` or `conflict`. The top-level `th_callid` describes the source, and
each leg's `th_callid` describes that leg, so an answer asked from the caller
side still says which leg OpenSIPS hid and whether it joined.

**One hop.** This route answers the legs one step from the Call-ID asked about.

- To walk a whole tree, use `GET /v1/dialogs/:call_id/tree` (below), or follow
  each leg's `call_id` back into this route.
- The MCP tool `find_correlated` returns the same shape.

Returns `404` if the Call-ID is not found.

### GET /v1/dialogs/:call_id/tree

The whole tree of legs reachable from this call, walked transitively across a
B2BUA, SBC or PBX. `/correlated` answers one hop. This route follows every
identifier match to the end.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/a1b2c3%40example.com/tree | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "root_call_id": "a1b2c3@example.com",
  "legs": [
    { "call_id": "a1b2c3@example.com", "depth": 0, "parent_call_id": null, "score": null, "strategy": null, "method": null, "identifier_match": null, "followed": true, "th_callid": null },
    { "call_id": "d4e5f6@sbc.example.com", "depth": 1, "parent_call_id": "a1b2c3@example.com", "score": 100, "strategy": "session_id", "method": "header", "identifier_match": true, "followed": true, "th_callid": null }
  ],
  "total_legs": 2,
  "max_depth": 1,
  "truncated": false,
  "heuristic_edges": 0,
  "total_messages": 12,
  "first_activity": "2026-09-15T12:00:00+00:00",
  "last_activity": "2026-09-15T12:00:41+00:00",
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**A timing guess is a leaf.**

- `followed` is false on a leg reached by
  `timing_heuristic`.
- The walk does not search its subtree, because a guess is
  not firm enough to walk through.
- `heuristic_edges` counts the guesses in the
  tree.
- `truncated` is true when the row cap stopped the walk early.
- `th_callid` is each leg's own topology-hiding status, as on `/correlated`.
- Follow each leg's `call_id` to `/v1/dialogs/{call_id}` for its detail.

**The walk is symmetric.** Naming any leg returns the same tree, rooted at what
you named.

- The MCP tool `get_call_tree` returns the same walk, with each leg's dialog
  summary embedded.

Returns `404` if the Call-ID is not found.

### GET /v1/dialogs/compare

Two calls side by side, with the fields that differ named for you. This is the same
comparison the MCP `compare_dialogs` tool answers.

**Query parameters:**

- `a` (required) — Call-ID of the first call. A Call-ID with no dialog is a `404`.
- `b` (required) — Call-ID of the second call. A Call-ID with no dialog is a `404`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" "https://127.0.0.1:8080/v1/dialogs/compare?a=call-a@example.com&b=call-b@example.com" | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "a": {
    "call_id": "call-a@example.com",
    "state": "InCall",
    "final_status_code": 200,
    "msg_count": 7,
    "methods": ["ACK", "BYE", "INVITE"],
    "hints": []
  },
  "b": {
    "call_id": "call-b@example.com",
    "state": "Failed",
    "final_status_code": 486,
    "msg_count": 3,
    "methods": ["INVITE"],
    "hints": ["the callee was busy"]
  },
  "differences": ["state", "final_status_code", "msg_count", "methods"],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`differences` names the fields that moved.**

- It is a subset of `state`,
  `final_status_code`, `msg_count` and `methods`, in that order.
- It is empty when the
  two calls match on all four.
- A client that diffs the two itself sometimes
  reports a difference that is not there. So the route names them.
- `hints` rides
  along per side but stays out of the diff.

### GET /v1/dialogs/:call_id/lint

The RFC-conformance defects this dialog trips. Each comes with its rule, severity,
basis and the RFC section it reads from. These are the same checks the CLI `--lint` runs.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/a1b2c3%40example.com/lint | jq .
```

**Response:**

```json
{
  "schema_version": 1,
  "call_id": "a1b2c3@example.com",
  "finding_count": 1,
  "findings": [
    {
      "rule_id": "SIP-3261-8.1.1.6-MAX-FORWARDS-MISSING",
      "severity": "warning",
      "basis": "should",
      "rfc": 3261,
      "section": "8.1.1.6",
      "message_index": 0,
      "observed": "no Max-Forwards header",
      "expected": "a Max-Forwards header on the request",
      "explanation": "A request with no Max-Forwards can loop indefinitely across proxies."
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

**`basis` says how firm each finding is.**

- `must` is an RFC breach.
- `should` is a recommendation deviated from.
- `interop` is a wart deployed equipment mishandles.
- `observation` is a promise the wire contradicts.

Act on `must` findings first. The media-derived rules run too, from the
dialog's RTP streams.

The MCP tool `lint_dialog` reports the same findings from the same linter. It adds
the frame pointers and suppression accounting an agent uses.

Returns `404` if the Call-ID is not found.

### GET /v1/dialogs/:call_id/vcon

Export one observed dialog as a [vCon](https://datatracker.ietf.org/doc/draft-ietf-vcon-vcon-core/)
container. vCon is the IETF interchange format for a conversation record.

This route exists only in a build that carries the `vcon` feature.

- `--features full` includes it. The default build does not.
- A build without it has no route at that path. So the server answers `404` for every Call-ID.
- Check `sipnab --version`, which lists the features compiled in.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/dialogs/test-call-1%40192.0.2.1/vcon" | jq .
```

Percent-encode the `@`. A raw `@` in the path works in most clients, and the
escaped form works in all of them.

A run started with `--content-deny-header NAME` answers `403` for a dialog
whose messages carry that header. It names the header in the problem detail.
The batch export does not write that dialog either. See
[When a container is missing on purpose](vcon-read.md#when-a-container-is-missing-on-purpose).

**Response:** the container. Started with `--node-name capture-01` on
[`tests/fixtures/sip_call.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip_call.pcap), the server answers this request with the
same members and values as the container that
[Read what came out](vcon-read.md#read-what-came-out) shows in full for the same
Call-ID, except `uuid` and `created_at`, which differ on every export. The
server writes the members of each object in alphabetical order.

The `sip-message-trace` attachment carries one entry per SIP message and
grows with the call.

The container arrives as a JSON object. So `jq` reads straight into it. No
field holds the whole container as a string for a client to parse a second
time.

#### What you must not conclude from this container

A sipnab vCon records an **observation**, never a recording. sipnab watched
these packets go past. It did not:

- place the call,
- record it,
- ask anyone for permission to keep the result.

Four absences follow from that:

- **No media by default — but `--retain-audio` changes that.**
  - Without it, the container carries signaling only.
  - An empty `streams` list elsewhere in
    this API means "no RTP reached this capture". A vCon says nothing at all
    about audio.
  - With `--retain-audio`, the export decodes the dialog's RTP. It
    emits the WAV **inline as base64url**, up to a 5 MiB budget.
  - Above that budget it refuses with a note. It does not truncate.
  - That is call CONTENT, not metadata, and
    the operator opted into it. Treat such a container as a recording for every
    retention and disclosure purpose.
  - [vCon](vcon.md) documents the same behavior.
- **No signature.** Nothing here carries a JWS.
  - A signature would say sipnab
    vouches for the contents of the conversation.
  - sipnab vouches only for what it saw.
- **No party name sipnab vouches for.**
  - sipnab EMITS a `name` when the wire
    carried a display name, beside `sip_display_name`.
  - Every party carries `validation: "none"`. That is a claim by whoever sent the request, not an identity
    anyone checked.
  - A display name is personal data. A redaction step must cover `name` as
    well as `sip_display_name`.
- **No consent record.** Nobody gave sipnab permission for anything. An
  empty consent field would read as "none recorded" rather than "never asked".

**Read `capture_completeness.note` before you treat a container as a record of
the call.**

- vCon has no field for "this container is an incomplete record".
- So sipnab writes the caveat into two places a consumer walks past:
  - the `analysis` body,
  - the `sipnab-capture-completeness` attachment.
- Both come from one value. So they cannot disagree.

The note names what this run read and what it
dropped:

- messages idle compaction discarded,
- SIP a port gate refused,
- blind spots the capture analysis ranked.

That is the difference between a short
call and a capture that missed most of one.

Two details worth knowing before you build on the output:

- `dialog[0].type` reaches `"incomplete"` only when sipnab observed a final
  failure response.
  - sipnab never sets it because the capture missed part of the
    call.
  - That would turn a limitation of the tap into an accusation
    against the traffic.
- `uuid` stays the same for one dialog however many times you ask for it. So a
  consumer can deduplicate on it.
  - `created_at` records when sipnab wrote the
    container. It moves on every request.
  - Two captures of the same Call-ID on one
    node share a `uuid`. This door knows the call and not the file it
    came from.

Returns `404` if the Call-ID is not found. Returns `404` for every Call-ID in a
build without the `vcon` feature.

### GET /v1/dialogs/:call_id/audio

The call's decoded RTP audio as a standalone `audio/wav` file. It is mono for one
direction, stereo for two. In stereo, each channel starts at the capture time of its
party's first retained packet, with silence before it, so the two parties
line up as they spoke.

- These are the same bytes the MCP `export_audio` tool writes and
  the vCon exporter inlines.
- So a `.wav` saved here verifies against a container's `content_hash`.

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/dialogs/abc123@203.0.113.9/audio -o call.wav
```

**One stream of the call:** add `?ssrc=` to get that RTP stream alone, in
mono, instead of the whole call. The SSRC is hex, with or without `0x`.
When more than one stream of the call has the SSRC, narrow it with `src`
(the sender's `IP:port`), `dst` (the receiver's `IP:port`) or `session`
(the stream's `session` field).

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" 'https://127.0.0.1:8080/v1/dialogs/abc123@203.0.113.9/audio?ssrc=0x1A2B3C4D&src=203.0.113.9:40000' -o stream.wav
```

- No stream of the call matches: `404`, and the body lists the call's streams.
- More than one matches, a part does not parse, or `src`, `dst` or `session`
  came without `ssrc`: `400`. The body says which, and lists the matches.
- The selected stream has nothing to decode: `422`, as for the whole call.
- The how-to is [Listen to one stream of a call](call-quality.md#listen-to-one-stream-of-a-call).

**Response:** the WAV bytes, `Content-Type: audio/wav`.

- A `Content-Disposition` names the download after a sanitized Call-ID, with
  `_0x` and the SSRC added for one stream.
- An `Sipnab-Audio-Partial` header carries one bit: `true` when the file falls
  short of the call. A program branches on it without parsing the RIFF chunks.
- A `Sipnab-Dialog-Seen` header says whether this capture holds the call's SIP
  dialog.

**On a media-relay host the dialog is not required.**

- A relay sees the RTP and
  its own control traffic, never the SIP.
- So its streams carry the Call-ID the
  relay named while the capture holds no dialog.
- The route exports those streams' audio and
  answers `Sipnab-Dialog-Seen: false`.

**A provenance note travels inside the file, not only in a header.** It names:

- the mechanism (`sipnab-capture`),
- the version that wrote it,
- when the file is partial, how:
  - a wrapped payload ring,
  - a stream sipnab could not decode,
  - a direction the capture never saw,
  - silence where the RTP timestamps show no audio arrived (lost packets, or
    the sender pausing), with its length in milliseconds,
  - repeated packets sipnab dropped, and timestamp jumps longer than the
    stream that sipnab did not fill,
  - from 0.6.3, gaps that sipnab did not fill because one direction of a file
    holds at most 2 hours of silence at 48 kHz, and 12 hours at 8 kHz.

So a `.wav` forwarded and played months later
still says what it is and what it leaves out.

The audio carries only what the
capture point saw and what retention kept. It is not a recording the endpoints
made.

sipnab must have retained the payload (start the server with `--retain-audio`).
Otherwise there is nothing to decode.

- A Call-ID that neither a dialog nor any RTP
  stream carries is a `404`. Its body names both searches. For the Call-ID
  `does-not-exist@nowhere` it reads `no SIP dialog and no RTP stream
  associated with call_id 'does-not-exist@nowhere' in this capture`.
- A call this capture holds is a `422` when:
  - it carries only codecs sipnab does not decode, or
    G.729 without its tables (sipnab decodes PCMU, PCMA, G.722, Opus, and
    G.729 once [`sipnab g729 install`](g729.md) has run), or
  - this run did not keep its payload.

  The body names which. It is never a silent empty file.

## Live audio

### GET /v1/calls/live

The calls in progress whose audio this server serves. Each such call:

- matches a `[[vcon.rule]]` with `live_audio = true`,
- has not ended,
- is not withheld by `--content-deny-header`.

See
[Hear a call while it is in progress](vcon-rules.md#hear-a-call-while-it-is-in-progress).

```bash
curl --cacert tls/ca.pem -s https://127.0.0.1:8080/v1/calls/live
```

**Response:**

```json
{"calls": [{"audio": "/v1/calls/1-4412@192.0.2.10/audio",
            "call_id": "1-4412@192.0.2.10",
            "started": "2026-10-13T09:14:02.120194+00:00",
            "state": "InCall", "streams": 2}]}
```

A server with no `live_audio` rule answers `404`.

When the server
authenticates, these routes need a token minted with `--token-scope audio`.
No other scope reaches them, `full` and the static `--api-key` included.

### GET /v1/calls/live/events

The same calls as server-sent events:

- on connecting, one `call` event for each
  call `GET /v1/calls/live` lists,
- then one for each call that appears.

Each event's data is the call as `GET /v1/calls/live` gives it. A transcriber
watches this and opens each call's audio socket, without polling.

```bash
curl --cacert tls/ca.pem -s -N https://127.0.0.1:8080/v1/calls/live/events
```

```text
event: call
data: {"audio":"/v1/calls/1-4412@192.0.2.10/audio","call_id":"1-4412@192.0.2.10","started":"2026-10-13T09:14:02.120194+00:00","state":"InCall","streams":2}
```

### GET /v1/calls/:call_id/audio

The call's audio as sipnab captures it, over a WebSocket ([RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)).
`call_id` is the call's Call-ID, as `GET /v1/calls/live` lists it. The request
must be a WebSocket upgrade. Any other request is a `400`.

The server sends:

| Message | Content |
|---------|---------|
| Text, `"type": "stream"` | A stream, before its first packet: `stream` (its index), `ssrc`, `src`, `dst`, `codec`, `rate` (samples per second) and `format` (`s16le`); for a G.729.1 stream also `decoded_as`, saying the audio is the G.729.1 core layer decoded as G.729 at 8 kHz and naming the bit rates of the frames decoded before the announcement (see [The core layer of G.729.1](g729.md#the-core-layer-of-g7291)) |
| Binary | One RTP packet's audio, or silence of the length of audio that did not arrive: where a packet's RTP timestamp is ahead of where the previous packet's audio ended, a message of zero samples covering the difference comes first. The first byte is the stream's index; the rest is 16-bit little-endian PCM at the stream's `rate`. The server sends a packet that repeats a timestamp once |
| Text, `"type": "skipped"` | A stream whose codec sipnab does not decode: `ssrc`, `codec`, `reason`. The server sends none of its packets |
| Text, `"type": "gap"` | `packets` of stream `stream` left retention before the server sent them, so the audio has a gap there |
| Text, `"type": "end"` | The call ended (`reason`); a close with code 1000 follows |

For a call that has already ended, the server sends it from its first retained packet.
It then ends and closes the socket.

- sipnab decodes the audio from what it
  retained. So sipnab must retain it. A `live_audio` rule turns retention on.
- Audio a key could not decrypt is never sent.

The server answers:

- a ping with a pong,
- a close with a close,
- a frame that breaks RFC 6455 with a close
  carrying code 1002.
  - It does the same for a client frame longer than 4096 bytes.
  - A client sends only control
    frames, which RFC 6455 caps at 125 bytes.

A Call-ID no
`live_audio` rule matches, or that `--content-deny-header` withholds, is a
`404`. sipnab keeps at most 32 of these sockets open at once, and answers one
more with `503`.

The handshake, with `curl`:

```bash
curl --cacert tls/ca.pem -s -i -N -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  "https://127.0.0.1:8080/v1/calls/1-4412@192.0.2.10/audio" --output - | head -4
```

```text
HTTP/1.1 101 Switching Protocols
upgrade: websocket
connection: Upgrade
sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
```

## RTP streams

The SSRC in the commands, the number that identifies a stream, is an example too. With
the sample file of Getting started, use `0x343da99b`.

### GET /v1/streams

List all tracked RTP streams with quality metrics.

**Query parameters:**

| Parameter  | Type  | Default | Description |
|------------|-------|---------|-------------|
| `orphaned` | bool  | --      | `true` keeps only streams no dialog claims, `false` only those one does. The test is the stream's dialog association, applied from the stream's first packet, so `orphaned=true` catches short unclaimed streams as well as long ones |
| `mos_below`| float | --      | Keep only streams whose **grounded** estimated MOS is strictly below this threshold. Streams whose codec has no impairment value score a placeholder meaning "unknown", not a low score, and are never selected by this filter -- `ungrounded_excluded` in the response counts what the filter skipped |
| `limit`    | int   | 50      | Maximum results. Ceiling is `--api-max-rows` (1000 by default), not a fixed limit |
| `offset`   | int   | 0       | Pagination offset |

**curl** — every tracked stream:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/streams | jq .
```

Or narrow it to the streams that are actually degraded. Ask for those
whose estimated MOS is below a threshold:

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  "https://127.0.0.1:8080/v1/streams?mos_below=3.0" | jq .
```

<details>
<summary>The same in Python, Go and JavaScript</summary>

**Python:**

<!-- snippet: clients/python/list_streams.py#list-streams -->
```python
query = urlencode({"mos_below": 3.0})
req = Request(
    f"{BASE}/v1/streams?{query}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    data = json.load(resp)
for s in data["streams"]:
    print(f"SSRC {s['ssrc']}: MOS={s['mos']:.1f}, loss={s['loss_pct']:.1f}%")
```

**Go:**

<!-- snippet: clients/go/list-streams/main.go#list-streams -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/streams?mos_below=3.0", nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/streams: %s", resp.Status)
}

var result struct {
	Streams []struct {
		SSRC    string  `json:"ssrc"`
		MOS     float64 `json:"mos"`
		LossPct float64 `json:"loss_pct"`
	} `json:"streams"`
	Total int `json:"total"`
}
if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
	return err
}
for _, s := range result.Streams {
	fmt.Printf("SSRC %s: MOS=%.1f, loss=%.1f%%\n", s.SSRC, s.MOS, s.LossPct)
}
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/list-streams.mjs#list-streams -->
```javascript
const resp = await fetch(`${base}/v1/streams?mos_below=3.0`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/streams: ${resp.status} ${resp.statusText}`);
const { streams } = await resp.json();
streams.forEach(s =>
  console.log(`SSRC ${s.ssrc}: MOS=${s.mos.toFixed(1)}, loss=${s.loss_pct.toFixed(1)}%`)
);
```

</details>

**Response:**

```json
{
  "schema_version": 2,
  "total": 14,
  "offset": 0,
  "limit": 50,
  "ungrounded_excluded": 0,
  "streams": [
    {
      "ssrc": "0x1a2b3c4d",
      "codec": "PCMU",
      "src": "192.0.2.1:10000",
      "dst": "192.0.2.2:20000",
      "packets": 4820,
      "jitter_ms": 2.1,
      "loss_pct": 0.0,
      "orphaned": false,
      "associated_dialog": "12013223@203.0.113.195",
      "mos": 4.2,
      "mos_grounded": true,
      "mos_grounding": "published"
    }
  ],
  "capture_identity": {
    "node": "capture-01",
    "instance": "117b0818df1033d4fd2a28-2",
    "dialog_generation": 13,
    "stream_generation": 2
  }
}
```

#### What the MOS is worth

`mos` is always a number, on every stream. It is not always a measurement.

sipnab scores MOS with the ITU-T G.107 E-model. It needs an equipment
impairment factor (`Ie`) for the codec.

- G.113 publishes one for some codecs and
  not for others.
- For a codec with none, the score falls back to a placeholder
  that means **"unknown"**.
- It does not mean "about 4.2", even though 4.2 is roughly what it
  prints.
- A placeholder and a genuine G.711 estimate are byte-identical in the
  `mos` field.

Three keys keep them apart:

| Key | Type | Meaning |
|-----|------|---------|
| `mos_grounded` | bool | `true` when `mos` rests on a real impairment value. Always present -- every stream has a grounding, and an absent key would read as "unknown", which is a different claim |
| `mos_grounding` | string | Which one: `published` (ITU-T G.113), `operator_declared` (this deployment's `[media.codec_ie]`), or `unpublished` (the placeholder) |
| `mos_note` | string | The caveat, when there is one. **Absent** for a `published` score, which has nothing to disclose |

sipnab keeps `published` and `operator_declared` apart because the remedies
differ:

- A published score that looks wrong means suspecting sipnab's vantage
  point.
- A declared one means suspecting a file on your own disk.

#### AMR-WB gets a second MOS, on its own scale

`mos` is the narrowband E-model. It cannot score a wideband codec, because the
narrowband and wideband models use different scales. An AMR-WB stream whose
mode sipnab could read gets a second figure instead:

| Key | Type | Meaning |
|-----|------|---------|
| `mos_wideband` | number | `MOS_CQEW` on the ITU-T G.107.1 wideband scale |
| `mos_wideband_context` | string | `monotic` (handset or monaural headset) or `diotic` (stereo headset or speakerphone) |
| `mos_wideband_unavailable` | string | Why there is no wideband score: `unpublished_mode` or `loss_not_computable` |

**Do not compare `mos_wideband` with `mos`.** They are different scales.
Averaging them, plotting them on one axis, or applying one threshold to both
produces a number that means nothing.

The listening context travels with the figure for these reasons:

- ITU-T G.113 (09/2024) tabulates the two separately, in Tables IV.1 and IV.3.
- At the slowest mode, 6.6 kbit/s, their `Ie,WB` values (41 and 56) differ by
  15 R-points, about 0.59 MOS.
- A capture cannot tell which the far end used. So `[media] listening_context`
  declares it. The default is `monotic`.

Two things stop a score existing, and they are different answers.

- G.113 publishes no impairment for that mode in that context.
  - That is a gap in the tables.
  - Three of the nine modes have no diotic value at all.
- Or the stream lost
  packets and G.113 publishes no robustness factor for its mode.
  - That makes this one stream impossible to score.
  - The tables are not silent in this case.

**AMR-WB under
loss on a handset is not computable from published data.** sipnab says so.
It does not substitute the figure from the other listening context.

A stream that is not AMR-WB carries none of these keys, including no reason. A
call nobody tried to score on the wideband scale is not a call that failed to.

#### AMR and AMR-WB: which mode the sender used

AMR chooses a bitrate per frame and changes it under congestion.

- The codec name does not say which one.
- The nine AMR-WB modes are about a full MOS point
  apart.
- So "AMR-WB" on its own leaves the score ambiguous.

sipnab reads the mode
out of the RTP payload header and reports what it found:

| Key | Type | Meaning |
|-----|------|---------|
| `amr_mode_kbps` | number | The one mode every readable frame used, in kbit/s. Absent when the sender switched mode during the stream |
| `amr_modes_observed` | number | How many distinct speech modes the payloads carried. Absent, never zero, when sipnab read no mode at all |

Read the two together.

- Both absent means sipnab could not read the payloads.
- An `amr_modes_observed` above 1 with no `amr_mode_kbps` means it read them and
  the sender moved.

Three things stop sipnab reading a mode. Each is a real answer rather than
a gap.

- The codec is not AMR or AMR-WB.
- No SDP for the stream reached this
  process, so the packing is unknown.
  - [RFC 4867](https://www.rfc-editor.org/rfc/rfc4867.html) defines two.
  - They put the frame type in different bits.
  - So guessing gives a plausible wrong mode rather
    than an error.
- Or the session negotiated `interleaving`, which moves every
  offset in the payload.

Comfort noise carries no mode, and sipnab does not count it.

- A stream in discontinuous transmission may send nothing but silence descriptors.
- It reports no modes observed.
- That is the honest answer: the sender described no
  speech.

Act on `mos_grounded` before acting on `mos`. Otherwise a dashboard that sorts
by MOS and shows the worst ten fills with streams nobody ever scored.

> **`schema_version` 2.** A version 1 response has no `mos_grounded`,
> `mos_grounding` or `mos_note`, and its `mos_below` filter also selected
> placeholder scores. A client that asserts on the exact key set must accept
> the three keys.

The MCP `rtp_stats` tool carries the same three keys. The TUI's stream
detail view draws the same distinction. An ungrounded score renders muted and
annotated rather than in a quality band color.

#### Who named the dialog

`dialog_assertion` says who asserted the SDP media endpoint that tied this
stream to its Call-ID:

| Value | Who said it | What the address is |
|-------|-------------|---------------------|
| `signaled` | a negotiating party, in its own SDP | that party's endpoint |
| `media-relay` | an rtpengine relay, about a port it allocated | the leg's **midpoint** |

A relay's answer is authoritative about the port. rtpengine cannot be wrong
about which socket it opened. At the same time, it is not an endpoint.

- An operator might trace one-way audio to `192.0.2.40:38664`.
- They need to know whether that
  address is the far end or the box in the middle.
- The two lead to opposite
  next steps.

sipnab emits the key whenever it knows the answer, `signaled` included.

- **Absent means nobody recorded who asserted it.**
- It never means "a party did". That is a claim.
- Keeping the two apart is why the field exists.

It answers a different question from `dialog_origin`.
That field names the capture
**source** that delivered the assertion rather than its author. See
[rtpengine relay attribution](rtpengine.md) for how a relay comes to name a
call whose signaling sipnab never saw.

### GET /v1/streams/:id

Get a single RTP stream by SSRC hex string (e.g., `0x1a2b3c4d` or `1a2b3c4d`).

**curl:**

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" \
  https://127.0.0.1:8080/v1/streams/0x1a2b3c4d | jq .
```

<details>
<summary>The same in Python, Go and JavaScript</summary>

**Python:**

<!-- snippet: clients/python/get_stream.py#get-stream -->
```python
req = Request(
    f"{BASE}/v1/streams/{quote(SSRC, safe='')}",
    headers={"Authorization": f"Bearer {TOKEN}"},
)
with urlopen(req, timeout=10) as resp:
    stream = json.load(resp)
print(f"Codec: {stream['codec']}, Packets: {stream['packets']}")
```

**Go:**

<!-- snippet: clients/go/get-stream/main.go#get-stream -->
```go
req, err := http.NewRequest(http.MethodGet,
	baseURL+"/v1/streams/"+url.PathEscape(ssrc), nil)
if err != nil {
	return err
}
req.Header.Set("Authorization", "Bearer "+token)
resp, err := http.DefaultClient.Do(req)
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("GET /v1/streams/%s: %s", ssrc, resp.Status)
}

var stream struct {
	Codec   string `json:"codec"` // empty when no codec was identified
	Packets int    `json:"packets"`
}
if err := json.NewDecoder(resp.Body).Decode(&stream); err != nil {
	return err
}
fmt.Printf("Codec: %s, Packets: %d\n", stream.Codec, stream.Packets)
```

**JavaScript (Node.js):**

<!-- snippet: clients/javascript/get-stream.mjs#get-stream -->
```javascript
const resp = await fetch(`${base}/v1/streams/${encodeURIComponent(ssrc)}`, {
  headers: { Authorization: `Bearer ${token}` },
});
if (!resp.ok) throw new Error(`GET /v1/streams/${ssrc}: ${resp.status} ${resp.statusText}`);
const stream = await resp.json();
console.log(`Codec: ${stream.codec}, Packets: ${stream.packets}`);
```

</details>

**Response:** full RTP stream JSON. It includes:

- codec, packet counts, jitter, loss, associated dialog,
- the same MOS figures `GET /v1/streams` carries:
  - `mos`, `r_factor`, `mos_grounded`, `mos_grounding`,
  - `mos_note` when the MOS needs care,
  - for AMR-WB, `mos_wideband`, `mos_wideband_context` or `mos_wideband_unavailable`.

Returns `400` for invalid SSRC format, `404` if not found.

## Next

- [API routes for counts and findings](api-routes-counts.md)
- [Call the REST API from code](https://sipnab.com/docs/api-clients/)
