# Changelog

All notable changes to sipnab will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

sipnab is pre-1.0: the public API and the CLI surface are not stable, and a
breaking change may land in any release. Breaking changes are called out in the
entry that carries them.

## [Unreleased]

### Changed

- **Changelog sections 0.5.164 down to 0.5.80 are outlines too.**
  - Effect: each entry says what changed, what to do and where the detail is; entries about hooks, CI and tests are removed.
  - Docs: [The format of an entry](docs/internals/build-ci-release.md#the-format-of-an-entry).

## [0.5.273] - 2026-11-25

### Changed

- **Repeated MCP reports, `find_problems` and `/metrics` scrapes use less CPU on large captures.**
  - Effect: sipnab keeps each SIP message's CSeq position, and a summary of its SDP media lines once a query reads them.
  - Effect: On a 100,000-call capture, 3 `get_capture_report` calls ran 33% fewer instructions, 3 `find_problems` calls 42%, 3 `GET /metrics` scrapes 39%.
  - Effect: Reading 150,000 packets of a SIP capture with `-N` ran 0.85% fewer instructions; replies and output are unchanged.
  - Limit: On the 100,000-call capture, resident memory was 3.2% higher after loading it and 4.6% higher after 3 reports.
  - Docs: [Estimate memory for a larger capture](docs/benchmarks.md#estimate-memory-for-a-larger-capture)
- **Changelog sections 0.5.214 down to 0.5.190 are outlines too.**
  - Effect: each entry says what changed, what to do and where the detail is; entries about hooks, CI and tests are removed.
  - Docs: [The format of an entry](docs/internals/build-ci-release.md#the-format-of-an-entry).

### Fixed

- **TLS 1.2 captures decrypt every connection, not only the first ones.**
  - Was: With `--keylog` read at startup, a connection whose handshake came after the first decrypted record stayed encrypted and took an earlier connection's keys away.
  - Effect: Each connection gets its session when its own ServerHello arrives.
  - Docs: [TLS capture](docs/tls-capture.md)
- **A long `--keylog-watch` run keeps TLS key memory bounded.**
  - Was: Key log entries, ServerHello messages and sessions grew for the whole run, and each new key cost more than the one before.
  - Effect: Each has a bound; the end of the run and a first-time warning say what a bound dropped.
  - Limit: A key log file read at startup is always held whole.
  - Docs: [Error messages](docs/errors.md)

## [0.5.272] - 2026-11-25

### Added

- **The relay sessions answer gives each RTP socket's rate, from the relay and the capture.**
  - Effect: Each socket shows packets per second and kbps, and names the byte basis: UDP payload for the relay, RTP payload for the capture.
  - Do: Ask twice over REST, MCP or the TUI, or add `--relay-stats-interval N` to `--relay-sessions`.
  - Limit: A socket the capture holds no stream for reads `not_captured`, never 0.
  - Docs: [Read the rate media arrives at](docs/relay-statistics.md#read-the-rate-media-arrives-at)
  - Credit: Inspired by irontec/sngrep#581.

### Changed

- **A batch run exits without first freeing its stored calls and streams.**
  - Effect: The operating system takes the memory back at exit; the output, the output files and the exit status stay the same.
  - Effect: A `-N --quiet --analyze` run over 150,000 packets of a SIP-only capture runs 1.90% fewer instructions, and one with RTP 1.75% fewer.
  - Limit: callgrind counted the instructions; there is no wall-time figure, because the host stayed busy.

## [0.5.271] - 2026-11-24

### Changed

- **Reading a capture file runs fewer instructions per SIP message.**
  - Effect: The periodic idle-dialog sweep skips its time check for dialogs too short to compact; the output stays the same.
  - Effect: A `-N --quiet --analyze` run over 150,000 packets of a SIP-only capture runs 0.58% fewer instructions.
  - Effect: Measured the same way, the 0.5.270 per-message changes run 12.8% fewer instructions on 150,000 packets with RTP.
  - Limit: callgrind counted the instructions, a count host load does not change; there is no wall-time figure, because the host stayed busy.

### Fixed

- **`--split` and `--autostop filesize:` count name and TLS key blocks in pcapng output.**
  - Was: They left out the name-resolution and key-log blocks, so files and runs grew past the limit.
  - Effect: Both limits count every byte of the file on disk.
  - Docs: [Bound, split, and multi-interface captures](docs/cli-reference.md#bound-split-and-multi-interface-captures)
- **A batch run with `--filter` no longer reads every RTP stream for each SIP message.**
  - Was: At 100,000 calls, `--filter 'method == INVITE'` ran 31 times the CPU instructions of the same run with no filter.
  - Effect: A filter on SIP fields reads no streams; a filter on `rtp.*` or a media diagnosis field reads only that call's streams.
  - Docs: [Filter DSL reference](docs/filter-dsl.md)
- **A vCon export no longer re-reads every call in the capture for each container.**
  - Was: Each container ran the whole capture analysis again, and each container of an `export_vcon` page or `--export-vcon-when` run read every call's SDP again.
  - Effect: At 100,000 calls an `export_vcon` page of 50 containers runs about 10 times faster; the containers are unchanged.
  - Docs: [vCon export](docs/vcon.md)

### Security

- **etherparse goes from 0.21.0 to 0.21.1 (RUSTSEC-2026-0596).**
  - Was: etherparse 0.21.0 could read past a packet when it walked the IPv6 extension headers of a packet parsed in its lax mode.
  - Effect: A scan of `Cargo.lock` no longer reports the advisory.
  - Limit: sipnab parses IPv6 in etherparse's strict mode, which refuses a broken extension chain, so released binaries did not reach the faulty code.

## [0.5.270] - 2026-11-24

### Changed

- **Breaking: a relay question a run cannot ask exits 2 before it reads anything.**
  - Was: The run logged the reason, read the capture, and exited 0.
  - Effect: `--relay-stats`, `--relay-stats-call`, `--relay-stats-list`, `--relay-stats-interval` and `--relay-compare` refuse this way.
  - Effect: They refuse with no `--rtpengine-control`, on a capture file, or for an address that is not `IP:port`, with the reason on stderr.
  - Do: Ask the relay from a live capture (`-d <device>`), and drop these flags from scripts that read files.
  - Docs: [Ask a media relay about itself](docs/relay-statistics.md)
- **MCP queries and `/metrics` over every call no longer take 18 seconds on large captures.**
  - Effect: At 100,000 dialogs, MCP `aggregate_dialogs` takes 33 ms (was 18,013 ms); filtered `search_by_time` takes 28 ms (was 20,095 ms).
  - Effect: At 100,000 dialogs, filtered MCP `export_vcon` takes 1,287 ms (was 19,745 ms); `GET /metrics` takes 266 ms (was 18,632 ms).
  - Effect: In the TUI, `i` and `I` (clear dialogs) and `m` (carrier metrics) no longer read every stream once per call.
  - Limit: The times were measured on one 14-core host at a 1-minute load of 12 to 30.
- **Reading a capture file takes less CPU per SIP message.**
  - Effect: Printing and tracking a SIP message do less work, and sipnab parses each SDP body once instead of twice.
  - Effect: sipnab no longer reads a classic pcap file whole a second time to look for pcapng metadata; the output stays the same.
  - Limit: Measured for the printing change only: a one-core `-N --report` run on a SIP-only capture used 0.90 of the CPU time, at host load 5.5-52.5.

### Fixed

- **A pcapng with interfaces of different link types now gets the right frame times.**
  - Was: Microsecond timestamps were read as nanoseconds (dates in January 1970), and `if_tsoffset` was not added.
  - Was: A simple packet kept the block's padding bytes, and the second section's interfaces were numbered after the first section's.
  - Effect: Each frame uses its own interface's resolution and offset, and each section numbers its interfaces from zero.
  - Docs: [Link types](docs/encapsulations.md#link-types)
- **The F7 key line and the "Save as" prompt are whole at 40 columns.**
  - Was: Both ended at the dialog's edge, so `F1 fields`, `F2 save` and `Esc back` did not show.
  - Effect: Each wraps between keys onto the next row; a long name shows its end and the cursor behind an ellipsis mark.
  - Docs: [Save the dialog's filter under a name](docs/tui-walkthrough.md#save-the-dialogs-filter-under-a-name)
- **`--analyze` and vCon exports now count RTP streams discarded at `--max-streams`.**
  - Was: Only the end-of-run `retention:` line counted them; the analysis and the vCon carrier did not count them.
  - Effect: The retention finding has a streams row, and the vCon completeness carrier has `streams_rotated` and an `INCOMPLETE` clause.
  - Docs: [`--max-streams`](docs/cli-reference.md)
- **`--cores N` links media to calls whose SIP runs inside a tunnel.**
  - Was: Media outside a GRE, IP-in-IP or VXLAN tunnel that carried the SIP could lose its call, and two calls could merge into one stream.
  - Effect: Every worker reads the SDP of tunneled SIP, as it does for SIP outside a tunnel.
  - Docs: [Offline: `--cores`](docs/tuning-capture.md#offline---cores)
- **A forked call answered by more than one leg says so.**
  - Was: sipnab kept the first `2xx` as the dialog, and every later leg's answer was not recorded anywhere.
  - Effect: `--json-dialogs` and the REST dialog document list each later leg's `To` tag in `forked_answers`.
  - Effect: A response from another leg no longer counts in `timing.retransmits`.
  - Docs: [Output formats](docs/output-formats.md#one-object-per-dialog)
- **`--json-dialogs` streams carry the round trip the far end reported in RTCP.**
  - Was: Only `GET /v1/streams` carried `round_trip_ms`; `--json-dialogs`, the call report and vCon media quality left it out.
  - Effect: Each stream with a measured round trip carries `round_trip_ms` and `round_trip_source`.
  - Docs: [MOS and codecs](docs/mos-and-codecs.md)
- **A capture file cut short says why on stderr when the run exits 1.**
  - Was: With `SIPNAB_LOG=off` the run exited 1 and printed nothing.
  - Effect: stderr names each file that stopped early, its cause, and what the run is missing.
  - Docs: [Error messages](docs/errors.md)
- **Plugins run on `wasmi` 2.0.2.**
  - Was: The binaries linked `wasmi` 2.0.0, which crates.io lists as yanked.
  - Effect: `wasmi`, `wasmi_core`, `wasmi_ir` and `wasmi_collections` go to 2.0.2.

### Security

- **`url` goes from 2.5.8 to 2.5.9 in `Cargo.lock` (RUSTSEC-2026-0592).**
  - Was: Its `Url::origin()` overflowed the stack on a URL of nested `blob:` prefixes.
  - Effect: A scan of `Cargo.lock` no longer reports the advisory; `form_urlencoded`, which the binaries link, goes to 1.2.3.
  - Limit: `url` is a test-only dependency, so no released binary contained it.
- **`parquet` goes from 60.1.0 to 60.2.0 (RUSTSEC-2026-0595).**
  - Was: `parquet` wrote Bloom filters in plaintext inside a file with Parquet modular encryption.
  - Effect: The affected version leaves the build; `sipnab fleet serve` writes its history files with it.
  - Limit: sipnab never wrote modular encryption: `--store-encryption modular` and `both` exit 2, and `sealed` encrypts each whole file.

## [0.5.269] - 2026-11-21

### Added

- **A stability page and a script that compare two releases' REST API and JSON schemas.**
  - Effect: `scripts/contract-diff.py` labels each change `breaking` or `additive` and exits 1 on a breaking one.
  - Limit: Until 1.0 a release may still change any surface; the command line, config keys, MCP tools and metrics are not compared yet.
  - Docs: [Compare the REST API of two releases](docs/stability.md#compare-the-rest-api-of-two-releases)
- **`--drop-method` and `--only-method` drop whole SIP dialogs by their starting method.**
  - Effect: A dropped dialog is never stored; status line 1 and the capture report count it under its own finding.
  - Limit: sipnab accepts the 14 standard SIP methods and Kamailio's `KDMQ`, and refuses another name at startup.
  - Docs: [Drop whole dialogs by method](docs/tuning-capture.md#drop-whole-dialogs-by-method)
- **`d` in the call list shows only the dialogs that are not over.**
  - Effect: A REGISTER with an unanswered challenge or an expired registration counts as over.
  - Docs: [Find the dialogs that are not over](docs/tui-walkthrough.md#find-the-dialogs-that-are-not-over)
- **`L` in the call list sorts by each dialog's last message.**
  - Effect: Status line 1 now always names the sort, for example `Sort: Last update ▲`.
  - Docs: [Watch the dialogs updated last](docs/tui-walkthrough.md#watch-the-dialogs-updated-last)
- **New `[display]` keys set the TUI's starting fold, autoscroll, SDP form, colors and flow.**
  - Effect: `fold`, `autoscroll`, `sdp_display`, `color_mode` and `extended_flow`; the Mermaid exports follow `fold`.
  - Docs: [Set how the TUI starts](docs/tui-walkthrough.md#set-how-the-tui-starts)
- **`--sngrep-mode` gives the TUI sngrep's keys, colors and bottom key bar.**
  - Effect: On the call list, call flow, raw message and compare screens, each sngrep key does what it does in sngrep.
  - Do: Start with `--sngrep-mode`, or set `[display] sngrep_mode = true`; `--no-sngrep-mode` turns it off for one run.
  - Limit: sipnab commands whose keys sngrep uses move to other keys, listed in the F1 help.
  - Docs: [Use sngrep's keys and colors](docs/tui-walkthrough.md#use-sngreps-keys-and-colors)

### Changed

- **The message compare view colors only the characters that changed.**
  - Effect: A changed line sits beside its new form instead of on two half-empty rows.
  - Docs: [Keybindings](docs/keybindings.md)
- **The call list's `#` is the dialog's own number and never changes.**
  - Effect: Filters, searches, sorts, eviction and clearing keep each dialog's number.
  - Docs: [Keybindings](docs/keybindings.md)
- **The quit prompt shows that Enter quits, with Yes preselected.**
  - Effect: The popup and the key bar both say `Y/Enter` quits.
  - Docs: [Keybindings](docs/keybindings.md)
- **`Space` on the selected message in the call flow clears the selection.**
  - Effect: Its `Selected: message N` hint goes too.
  - Docs: [Keybindings](docs/keybindings.md)

### Fixed

- **REST routes read a request body only after the credential check.**
  - Was: A caller without a credential still had the server read and parse up to 1 MiB of JSON.
  - Was: `{"enabled": false, "enabled": true}` opened the persistence gate; the last copy of a key won.
  - Effect: A key given twice, or an object or array as a value, is a `400` whose `detail` names the rule.
  - Docs: [Bind address & connection limits](docs/rest-api.md#bind-address--connection-limits)
- **A filter's regexes have a budget, so one filter cannot take seconds to read.**
  - Was: A filter compiled every `=~` regex on reading; `(?i)` classes such as `[\D]` cost about 0.4 s per KiB, with no total.
  - Effect: One expression holds at most 8 regexes, 1024 bytes of regex text and 16 classes, checked before compiling.
  - Effect: MCP `search_messages` with `regex: true` also refuses a pattern of more than 16 classes.
  - Do: Join alternatives into one regex, or write `\d` and `\w`, which do not count, in place of classes.
  - Docs: [Parser constraints](docs/filter-dsl.md#parser-constraints), [Search messages with a regular expression](docs/mcp.md#search-messages-with-a-regular-expression)
- **sipnab drops a SIP/TCP message over `--max-tcp-buffer` whole and says so.**
  - Was: Its first 64 KiB came out as a malformed message, and sipnab read the rest of its body as the next message.
  - Effect: A warning names the peers, and the `capture quality:` line gives the total.
  - Effect: Reading resumes at the message after it, so sipnab keeps the rest of the connection.
  - Do: Raise `--max-tcp-buffer` for trunks whose messages carry large bodies.
  - Docs: [Tuning capture](docs/tuning-capture.md)
- **sipnab counts and warns about WebSocket frames over 64 KiB.**
  - Was: SIP in such a frame vanished from every count and output with no line saying so.
  - Effect: A warning names the frame's size, and the `capture quality:` line gives the total.
  - Docs: [Tuning capture](docs/tuning-capture.md)
- **sipnab warns about and counts RTP streams it discards at `--max-streams`.**
  - Was: At the cap the oldest streams left every report, and no line said so.
  - Effect: A warning names the cap and the count, and the end-of-run `retention:` line gives the total.
  - Docs: [Command-line reference](docs/cli-reference.md)
- **An arrow key split by ssh or tmux no longer acts as Esc.**
  - Was: The arrow became Esc and then the keys `[` and `B`.
  - Effect: A lone Esc acts after 25 ms.
  - Docs: [Keybindings](docs/keybindings.md)
- **A mouse wheel report split by ssh or tmux is no longer typed as keys.**
  - Was: Its bytes reached the view as `[`, `<`, digits and `M`, which could trigger key actions.
  - Limit: The Esc key still acts before the wheel event.
  - Docs: [Keybindings](docs/keybindings.md)
- **Quitting the TUI leaves a clean screen and the prompt at column 0.**
  - Was: Mouse reports reached the shell as typed text, and the prompt could start mid-line.
  - Limit: sipnab discards keys you type in the first 50 ms after quitting.
- **The message compare view keeps both messages' lines side by side.**
  - Was: A header that wrapped on one side shifted every later line.
  - Docs: [Keybindings](docs/keybindings.md)
- **The call flow folds a retransmission under its own message only.**
  - Was: It folded under another leg's arrow, or replaced an auth retry fold's label.
  - Docs: [Keybindings](docs/keybindings.md)
- **The call flow's compare hint goes away with its selection.**
  - Was: `Selected: message N` stayed on the call list after Esc, with nothing selected.
  - Docs: [Keybindings](docs/keybindings.md)

## [0.5.268] - 2026-11-20

### Fixed

- **A TUI save keeps the mode of the config file it updates.**
  - Was: Saving a named filter (`F2`), the column layout (`F10`) or name edits made a `0664` or `0640` config `0600`.
  - Effect: The file keeps its mode, and its group when you belong to that group; a new file is still `0600`.
  - Effect: TUI exports that replace an existing file keep its mode too; a notes file is always `0600`.
  - Docs: [Save the dialog's filter under a name](docs/tui-walkthrough.md#save-the-dialogs-filter-under-a-name)
- **The filter dialog shows a long save notice or refusal whole.**
  - Was: `Saved @name to <path>` and the duplicate-name refusal stopped at the dialog's right edge.
  - Effect: The message continues on the next rows, and a path in your home directory starts with `~`.
  - Docs: [Save the dialog's filter under a name](docs/tui-walkthrough.md#save-the-dialogs-filter-under-a-name)

## [0.5.267] - 2026-11-19

### Added

- **REST and MCP list the named filters and select dialogs by name.**
  - Effect: `GET /v1/filters` and the MCP `list_named_filters` tool list each `[filters]` name and its definition as written.
  - Effect: `named=<name>` selects a named filter on `/v1/dialogs`, `/v1/aggregate`, `/v1/dialogs/rates`, `/v1/talkers` and every MCP tool that takes `filter`.
  - Limit: `filter` and `named` together are refused, and so is a name nothing defines; the refusal lists the defined names.
  - Docs: [Select dialogs with a named filter](docs/rest-api.md#select-dialogs-with-a-named-filter)
- **A filter expression can be checked before use, with the position of an error.**
  - Effect: `GET /v1/filters/validate?expr=` answers `valid`, the parser's message and the character position where it stopped.
  - Effect: The MCP `validate_filter` tool reports the same `position`.
  - Docs: [Check a filter expression before using it](docs/rest-api.md#check-a-filter-expression-before-using-it)
- **The TUI filter dialog saves its filter as a named filter.**
  - Effect: `F2` in the dialog asks for a name and adds the filter to `[filters]` in your config file, keeping its comments.
  - Effect: The name is listed beside Named filter at once; a duplicate or invalid name is refused with the reason.
  - Effect: The REST API and MCP server of the same session resolve the new `@name` at once.
  - Effect: With no config file sipnab may write, sipnab keeps the name for the session and shows the `[filters]` line to add; `F3` copies it.
  - Docs: [Save the dialog's filter under a name](docs/tui-walkthrough.md#save-the-dialogs-filter-under-a-name)

### Fixed

- **A TUI save no longer replaces a config file you may not write.**
  - Was: Saving the column layout or name edits replaced a read-only file, or another user's, when its folder was writable.
  - Effect: sipnab leaves the file unchanged, and the message names the file, the cause, and `--config <writable file>` or `$SIPNAB_CONFIG`.
  - Docs: [Error reference](docs/errors.md), entry `cannot {action} {path}: {source}. {advice}`

- **A filter parse error lists `in_subnet` among the valid operators.**
  - Was: The `valid operators:` line of every filter error omitted `in_subnet`, which the parser accepts.
  - Effect: The line lists every operator the parser accepts, in the order it tries them.
  - Docs: [Filter DSL](docs/filter-dsl.md)

## [0.5.266] - 2026-11-19

### Added

- **The TUI filter dialog recalls expressions, lists the DSL, and copies the filter.**
  - Effect: `Up` and `Down` in the Expression field recall the expressions applied this session, newest first, each once.
  - Effect: `F1` in the dialog lists every Filter DSL field name, operator and combining word.
  - Effect: `Y` in the call list copies the filter in force as a quoted `sipnab --filter` command line and shows it.
  - Limit: The history keeps the newest 50; the command carries the capture source, not other run options.
  - Docs: [Use an earlier expression again](docs/tui-walkthrough.md#use-an-earlier-expression-again)

### Fixed

- **The `F7` dialog lists the named filters when opened from any view.**
  - Was: Opened first from the call flow or RTP streams, Named filter said `none in [filters]` though the config defined names.
  - Effect: Every view opens the dialog the same way, with the configured names beside Named filter.
  - Docs: [Keybindings](docs/keybindings.md#filter-popup)

## [0.5.265] - 2026-11-19

### Added

- **The TUI filter dialog takes a typed Filter DSL expression.**
  - Effect: The `F7` dialog's Expression field accepts any `--filter` expression and applies it with the other fields, on whole dialogs.
  - Effect: For a refused expression the dialog shows the parser's message and position, and the filter in force stays.
  - Effect: A session started with `--filter` or `[filter] expression` opens with it in the field and applied.
  - Docs: [Filter with an expression](docs/tui-walkthrough.md#filter-with-an-expression)

### Changed

- **The installer and download page no longer suggest WSL or a source build on Windows.**
  - Effect: Both say sipnab currently focuses on Linux and macOS, and that pull requests adding Windows support are welcome.
  - Effect: The download page marks no install choice for a Windows visitor.
  - Docs: [Contributing](CONTRIBUTING.md)

## [0.5.264] - 2026-11-18

### Fixed

- **`--autostop filesize` stops a run that also uses `--split`.**
  - Was: With a `--split` size below the limit, the run never stopped and wrote its whole input.
  - Effect: The limit counts all split files together, the files `--split-keep` deleted included.
  - Docs: [Command-line reference](docs/cli-reference.md)
- **A call read from a vCon is not reported `no_media` beside a pcap's RTP.**
  - Was: `-I call.vcon.json -I other.pcap` flagged the vCon's answered call, and `--analyze` ranked it critical.
  - Effect: A vCon holds no packets, so the run's RTP from other inputs is not judged against its call.
  - Docs: [Filter DSL](docs/filter-dsl.md)
- **A message both the wire and a HEP feed delivered counts once.**
  - Was: A run reading both sources counted each message twice, the second copy as a retransmission.
  - Effect: `msg_count` and retransmissions count each message once; the new `seen_by` field counts per source.
  - Limit: Copies merge only when their bytes are identical and they arrive within 2 seconds.
  - Docs: [Messages two sources delivered](docs/output-formats.md#messages-two-sources-delivered-seen_by)

## [0.5.263] - 2026-11-17

### Fixed

- **`--kill-scanner` and `-K` keep answering scanners when stderr can no longer be written.**
  - Was: A run whose stderr lost its reader (`2>&1 | head`) or hit a full disk stopped answering scanners, with no visible warning.
  - Effect: The scanner-kill worker drops a log line it cannot write, and keeps answering for the whole run.
  - Docs: [The run stops answering scanners when stderr goes away](docs/troubleshooting.md#the-run-stops-answering-scanners-when-stderr-goes-away).

## [0.5.262] - 2026-11-17

### Security

- **The VEX document lists chrono's unmaintained advisory as not affecting sipnab.**
  - Effect: `vex/sipnab.openvex.json` states RUSTSEC-2026-0543 as `not_affected`; `cargo deny` accepts it with that reason.
  - Limit: chrono stays in the dependency tree, because rmcp and arrow/parquet require it.
  - Docs: [SECURITY.md](SECURITY.md)

## [0.5.261] - 2026-11-16

### Changed

- **A datagram that cannot be HEP is turned away without building an error.**
  - Effect: Testing an RTP packet for HEP no longer costs sipnab an allocation and a backtrace.
  - Effect: Building that error was 1.13% of CPU samples on a capture with RTP; it is now none.
  - Limit: The run time of `-N --report -I` did not change beyond the spread between measurement rounds.

### Fixed

- **A TUI no longer keeps running at full CPU after its terminal closes.**
  - Was: On macOS and Linux, a terminal lost while sipnab read a key, such as a killed tmux session, could leave it spinning until killed.
  - Effect: sipnab reads its terminal itself and stops when a read finds it gone, exiting 129 as on `SIGHUP`.
  - Effect: The TUI no longer asks the terminal for the cursor position at startup.
  - Docs: [A terminal interface that outlives its terminal](docs/troubleshooting.md#a-terminal-interface-that-outlives-its-terminal).

### Security

- **`sipnab g729 install` started as root downloads the package as another user.**
  - Was: The download, its TLS client and the unzip of the ITU-T package ran as root.
  - Effect: They run as `--user`, else `[privilege] user`, else `nobody`; root only checks the table file and installs it.
  - Do: Give that user a writable `TMPDIR` and a readable CA bundle and sipnab binary, or pass `--no-priv-drop` to download as root.
  - Docs: [Install as root](docs/g729.md#install-as-root).

## [0.5.260] - 2026-11-16

### Fixed

- **The post-capture JSON flags print JSON only, without the per-message lines.**
  - Was: `--json-dialogs`, `--json-stun`, `--json-analyze` and `--yang-analyze` printed the per-message lines first, so `jq` failed without `--no-cli-print`.
  - Effect: Each implies `--no-cli-print`; `--json`, `--json-pretty`, `-T` or `--fail2ban` beside it still prints the per-message stream.
  - Docs: [Output formats](docs/output-formats.md).
- **sipnab refuses an HTTPS answer cut short instead of using it.**
  - Was: A body that stopped early, on a timeout, a reset or a close, counted as the whole answer.
  - Effect: `sipnab fleet`, `--vcon-fetch`, `--vcon-audio-fetch`, `[[vcon.enrich]]` services, SCITT receipts and x5u chains refuse it, naming the bytes read.
  - Effect: A `sipnab fleet` row reads `the answer ended after 9 of its 40 bytes` where it read `the answer is not JSON`.
  - Docs: [Errors: so the file is not whole](docs/errors.md#url-problem-so-the-file-is-not-whole).
- **A signal no longer drops a live RTP datagram or an rtpengine request.**
  - Was: A signal such as `SIGHUP` during a send counted the datagram as unsent, or failed the relay request with `sending <command> to <relay>`.
  - Effect: sipnab sends again within the same wait: 20 ms for live RTP, the control timeout for rtpengine.
- **A paused TCP or TLS HEP listener keeps waiting senders at a `--duration` stop.**
  - Was: A listener paused over a second as it reached the deadline could close waiting connections unread, or give up a TLS handshake.
  - Effect: The listener takes its backlog and finishes handshakes for 1 second after it sees the stop, however long the pause.
  - Docs: [What a TCP or TLS listener keeps when the run stops](docs/hep.md#what-a-tcp-or-tls-listener-keeps-when-the-run-stops).
- **`demos/mcp-stdio.sh` asks a loading capture at most `MCP_MAX_POLLS` times.**
  - Was: The helper sent one `capture_status` request more than `MCP_MAX_POLLS` before it gave up.
  - Effect: `MCP_MAX_POLLS=N` now means N requests; the default stays 400.
  - Docs: [See it work](docs/mcp.md#see-it-work).

## [0.5.259] - 2026-11-16

### Changed

- **A fleet center without its store file rebuilds its member list faster at start.**
  - Effect: The center builds only the heartbeat rows newer than the one it holds of each member, and starts serving sooner.
  - Limit: A damaged row older than every row the center holds no longer refuses its file at start; `sipnab fleet verify` reports that file.
  - Docs: [The files of the history store](docs/fleet.md#the-files-of-the-history-store).

### Fixed

- **A fleet center answers `503` while it rebuilds its member list at start.**
  - Was: The center bound its port before it opened its store, and a request got no answer until the rebuild ended.
  - Effect: Every request gets `503` with `Retry-After: 5` and the cause; a member keeps its heartbeats and delivers them after.
  - Docs: [What the center answers while it starts](docs/fleet.md#what-the-center-answers-while-it-starts).
- **A stop during a fleet center's start goes through its handler.**
  - Was: A SIGTERM or SIGINT during the rebuild at start ended the process at once, without the center's handler.
  - Effect: The center ends the rebuild before its next file and exits `0`; the store file keeps the members it held.
  - Docs: [What the center answers while it starts](docs/fleet.md#what-the-center-answers-while-it-starts).

### Security

- **A capture run started as root reads no byte of its `-I` files as root.**
  - Was: The run unpacked, probed and began reading its capture files as root, before it dropped to `--user` or `nobody`.
  - Effect: It opens each file as root and reads it as the drop user, so root-only files still read; `Reading N capture files` follows the drop.
  - Do: Give the drop user a writable `TMPDIR` such as `/tmp`, or the run stops at the first archive; other exit codes and messages are unchanged.
  - Limit: On macOS root's `TMPDIR` is private: archive or `.pcap.gz` input needs `TMPDIR=/tmp` or `--user`; under `--chroot DIR`, it needs `DIR/tmp` (mode 1777).
  - Docs: [Read capture files only root can read](docs/least-privilege.md#read-capture-files-only-root-can-read).

## [0.5.258] - 2026-11-15

### Added

- **`sipnab fleet verify` reads every row of every history file of a fleet center.**
  - Effect: The command reports each file it refuses with the first reason, changes nothing, and exits `0`, `1` or `2`.
  - Do: Run it as the center's user with `--store` and `--store-key-file`, after a restore and before you destroy an old store key.
  - Limit: It does not look for a row that two files hold, and does not read the store file or the intake.
  - Docs: [Verify the history store](docs/fleet.md#verify-the-history-store).

### Changed

- **The GitHub release page starts with the release's changelog section.**
  - Effect: What to do before an upgrade is on the release page, above the download table and the list of pull requests.
  - Effect: Links in that section point at the documentation as it was at the release's tag.
  - Docs: [The text of a release](docs/internals/build-ci-release.md#the-text-of-a-release).
- **Changelog sections 0.5.239 down to 0.5.215 are outlines too.**
  - Effect: each entry says what changed, what to do and where the detail is; entries about hooks, CI and tests are removed.
  - Docs: [The format of an entry](docs/internals/build-ci-release.md#the-format-of-an-entry).

### Fixed

- **A fleet center answers history questions when a FIFO has a history file's name.**
  - Was: The center opened the FIFO and waited for a writer, so each question that read that entry got no answer.
  - Effect: The center names the entry as refused, `is a pipe or FIFO, not a file of the history store`, and answers.
  - Docs: [Verify the history store](docs/fleet.md#verify-the-history-store).

## [0.5.257] - 2026-11-15

### Changed

- **Commands that parse a file you name no longer stay root when root starts them.**
  - Effect: Started as root, `--show-frame`, `--strip-secrets`, `--write-annotated`, `--find-in-files`, `--compare-captures`, `--vcon-validate` and `--vcon-resign` parse as `--user`, else `[privilege] user`, else `nobody`.
  - Limit: That user creates the output of `--strip-secrets`, `--write-annotated` and `--vcon-resign-out`; when it cannot write the directory, the command exits 2 before parsing.
  - Do: Name an output directory that user can write, pass `--user "$SUDO_USER"`, or keep root with `--no-priv-drop`, which prints one line saying so.
  - Limit: Gzip captures and archives unpack into `TMPDIR`, which that user must write; as root, `--find-in-files` exits 2 over the open-file limit.
  - Docs: [Run a command that parses a file as root](docs/least-privilege.md#run-a-command-that-parses-a-file-as-root).
- **Changelog entries are outlines: one lead line and up to five labeled lines.**
  - Effect: the sections 0.5.255 down to 0.5.240 are rewritten in this form; each entry says what changed, what to do and where the detail is.
  - Limit: older sections keep their paragraphs until they are rewritten; entries about hooks, CI and tests, which no user of a release sees, are removed.
  - Docs: [The format of an entry](docs/internals/build-ci-release.md#the-format-of-an-entry).

### Fixed

- **The fleet center answers pushes and status requests during a filing of call records.**
  - Was: Every push and status request waited until the whole filing ended, 607 to 633 ms for a full intake in a release build.
  - Effect: A request now waits only for the start and the end of a filing; the read and the write run without the center's lock.
  - Docs: [What waits during a filing](docs/fleet.md#what-waits-during-a-filing).
- **The key rotation how-to no longer tells you to destroy a key history files need.**
  - Was: The how-to said to destroy the old store key after the next start, and history files written before the rotation stay under that key.
  - Effect: The how-to now says to keep the old key loaded until retention has removed every history file written under it.
  - Do: If you rotated the store key since 0.5.249 and still have the old key file, keep passing it with `--store-old-key-file`.
  - Docs: [Encrypt the center's store](docs/fleet.md#encrypt-the-centers-store).

### Security

- **Commands that parse a file you name drop root before they parse it.**
  - Was: Started as root, `--show-frame`, `--strip-secrets`, `--write-annotated`, `--find-in-files`, `--compare-captures`, `--vcon-validate` and `--vcon-resign` unpacked and parsed their input as root.
  - Effect: Each opens its input as root, then unpacks and parses it as `--user`, else `[privilege] user`, else `nobody`; files only root can read still read.
  - Docs: [Run a command that parses a file as root](docs/least-privilege.md#run-a-command-that-parses-a-file-as-root).

## [0.5.256] - 2026-11-14

### Changed

- **Commands that listen or connect no longer stay root when root starts them.**
  - Effect: `sipnab fleet serve`, `sipnab fleet inventory`, `--vcon-forward`, `--vcon-fetch`, `--vcon-audio-fetch`, `--relay-holdings` and `--relay-sessions`, started as root, run as `--user`, else `[privilege] user`, else `nobody`.
  - Limit: The command exits 2 when that user cannot write the store directory, the spool or the output directory; the message names the path.
  - Limit: A fleet center that ran as root left its store owned by root, so its first start after the upgrade refuses.
  - Do: Give the path to that user (`chown -R nobody /var/lib/sipnab`), name a user who can write it (`--user sipnab`), or keep root (`--no-priv-drop`).
  - Docs: [Commands that do not capture](docs/least-privilege.md#commands-that-do-not-capture) and [Run the center as a service](docs/fleet.md#run-the-center-as-a-service).

### Fixed

- **A fleet center that receives SIGTERM right after it starts exits cleanly.**
  - Was: A SIGTERM that arrived just after the line `fleet center serving` ended the center with status 143, without its last store rewrite.
  - Effect: The center installs its stop handlers before it logs that line, so a stop at any time exits 0.

### Security

- **Commands that listen or connect drop root before they accept or connect.**
  - Was: Started as root, `sipnab fleet serve`, `sipnab fleet inventory`, `--vcon-forward`, `--vcon-fetch`, `--vcon-audio-fetch`, `--relay-holdings` and `--relay-sessions` stayed root for the whole run.
  - Effect: Each reads its key files as root, then runs as `--user`, else `[privilege] user`, else `nobody`.
  - Do: Start these commands as an ordinary user where you can; `--no-priv-drop` keeps root and logs one warning line.
  - Docs: [Commands that do not capture](docs/least-privilege.md#commands-that-do-not-capture).

## [0.5.255] - 2026-11-14

### Changed

- **The fleet center builds only the rows a history question selects.**
  - Effect: `GET /v1/fleet/calls` and `GET /v1/fleet/members/{id}/history` return the same rows in the same order under the same `limit`; the files do not change.
  - Effect: decoding one member's row group in each of 1,001 files took 158 to 162 ms, against 586 to 656 ms with the reader of 0.5.254.
  - Limit: a row that does not parse refuses its file only for a question that selects the row; the member-list rebuild at start still refuses it.
  - Docs: [The files of the history store](docs/fleet.md#the-files-of-the-history-store).

### Fixed

- **A stopping HEP listener on `tcp` or `tls` no longer drops a connection's last packets.**
  - Was: a signal during the one-second stop ended the forwarding, and the packets the socket still held were dropped without a message.
  - Effect: an interrupted read reads again inside the same one-second limit; a read that fails for another reason ends the forwarding with a debug line.
- **The binary sizes of 0.5.254 are stated as the release builds measured them.**
  - Was: the 0.5.254 entry gave 655,456 bytes of growth for the aarch64 gnu binary and none for the musl and `-noaudio` builds.
  - Effect: from 0.5.253 to 0.5.254, aarch64 gnu went from 27,103,912 to 27,693,832 bytes (+589,920) and x86_64 gnu from 31,853,960 to 32,532,744 (+678,784).
  - Effect: x86_64 musl went from 25,385,600 to 25,389,696 (+4,096) and x86_64 gnu `-noaudio` from 27,588,816 to 27,596,304 (+7,488); the two other builds did not change.
  - Docs: [Upgrade a center to compressed history files](docs/fleet.md#upgrade-a-center-to-compressed-history-files).
- **The `--version` samples in the install guide and the MCP deployment guide list `fleet-store`.**
  - Was: a gnu release build has printed `fleet-store` at the end of its feature list since 0.5.249, and the two samples still ended with `g729`.
  - Docs: [install guide](docs/install.md), [MCP deployment guide](docs/mcp-deploy.md).

## [0.5.254] - 2026-11-14

### Added

- **The MCP tool `search_messages` takes `regex: true` and reads its query as a regular expression.**
  - Effect: an agent can search by alternation, anchor or value shape; without the option the query stays a substring that ignores case.
  - Limit: a pattern is at most 1024 bytes, and one call scans for at most 5 s, then fails with `limit_exceeded`.
  - Docs: [Search messages with a regular expression](docs/mcp.md#search-messages-with-a-regular-expression), [`search_messages`](docs/mcp-tools-core.md#search_messages).

### Changed

- **The fleet center compresses its history files with zstd.**
  - Effect: `sipnab fleet serve` writes call record and heartbeat files with zstd at level 1 and still reads the uncompressed files of 0.5.249 to 0.5.253.
  - Limit: after a downgrade, a center of 0.5.249 to 0.5.253 answers no row from the compressed files and names them under `refused`.
  - Docs: [Upgrade a center to compressed history files](docs/fleet.md#upgrade-a-center-to-compressed-history-files), [error reference](docs/errors.md#parquet-column-column-is-compressed-with-codec-this-build-reads-zstd-and-uncompressed-files).

### Fixed

- **The table of tool-list sizes in the MCP tool reference holds measured figures again.**
  - Was: the `signaling`, `relay` and `full` rows were above the measured sizes, and ten of the eleven "with output schemas" figures were low.
  - Effect: the table holds the measurement.
  - Docs: [MCP tools](docs/mcp-tools.md).

## [0.5.253] - 2026-11-13

### Changed

- **Every task page now carries every part of a how-to.**
  - Effect: the eight Homer, Prometheus, fail2ban and TFPS pages gained the parts they lacked: prerequisites, the changes on other systems, or a check.
  - Docs: [Homer](docs/homer.md#before-you-start-your-sip-server), [Prometheus](docs/prometheus.md#before-you-start-your-sip-server), [fail2ban](docs/fail2ban.md#before-you-start-opensips), [TFPS](docs/tfps.md#before-you-start), [TFPS control](docs/tfps-sipnab.md#before-you-start), [Homer feed](docs/homer-sipnab.md#before-you-start), [Prometheus metrics](docs/prometheus-sipnab.md#before-you-start), [fail2ban feed](docs/fail2ban-sipnab.md#before-you-start).
- **The `-noaudio` `.deb` and `.rpm` packages carry the vCon export.**
  - Effect: `--export-vcon`, the `[[vcon.rule]]` rules and `--vcon-forward` run from a package that has no ALSA dependency.
  - Limit: the recordings are WAV, the packages refuse `audio_format = "opus"`, and the static musl tarballs are built without `vcon` as before.
  - Docs: [Export a call as a vCon](docs/vcon.md#before-you-start), [Install with your package manager](docs/install.md#install-with-your-package-manager).

### Fixed

- **The MCP relay tools report a reply of the wrong kind as `suspect`, with reason.**
  - Was: `query_relay` reported `outcome: "statistics"` or `outcome: "calls"` for a reply that did not answer its question.
  - Effect: `query_relay`, `relay_stats` and `relay_compare` report `outcome: "suspect"` with a `detail` such as "the relay answered with something other than a call list".
  - Docs: [MCP relay tools](docs/mcp-tools-relay.md).
- **A relay's refusal of a statistics question reads `refused` on every surface, not `suspect`.**
  - Was: MCP `relay_stats` and `relay_compare`, the REST statistics and compare routes, the TUI and the `--relay-stats-interval` poll reported `suspect`.
  - Effect: all of them report `refused` with `<relay>: <the relay's words>`; MCP carries the words in `refusal`.
  - Limit: the output changes only for a relay client that answers with a refusal reply; rtpengine reports a refusal inside its statistics reply.

## [0.5.252] - 2026-11-13

### Changed

- **The eight SIP server pages carry every part of a how-to.**
  - Effect: the OpenSIPS, Kamailio, Asterisk and FreeSWITCH pages, and the pages that run sipnab beside each, gained prerequisites and a check with a command.
  - Docs: [OpenSIPS](docs/opensips.md#before-you-start), [Kamailio](docs/kamailio.md#before-you-start), [Asterisk](docs/asterisk.md#before-you-start), [FreeSWITCH](docs/freeswitch.md#before-you-start).
- **The TypeScript MCP example installs `@modelcontextprotocol/client`.**
  - Effect: the example and the docs snippet import `Client` and `StdioClientTransport` from `@modelcontextprotocol/client` at 2.4.0; the example behaves the same.
  - Do: nothing; a copy of the example made from an earlier release keeps working with `@modelcontextprotocol/sdk`.
  - Docs: [Drive it from TypeScript](docs/mcp-deploy.md#drive-it-from-typescript).

### Fixed

- **The Asterisk guide's downloads no longer answer 404.**
  - Was: the install block fetched `asterisk-22.11.0.tar.gz` from a directory that keeps only the newest release of each series.
  - Effect: the block reads the server's `releases` directory, which keeps every release.
  - Docs: [Install Asterisk](docs/asterisk.md#install-asterisk).
- **The rtpengine, OpenSIPS and rtpproxy guides say which machine architectures their packages cover.**
  - Was: on arm64 the rtpengine install step installed `ngcp-rtpengine-daemon_<version>_amd64.deb`, and `apt-get` answered `Unsupported file`.
  - Effect: the rtpengine step names the file with `$(dpkg --print-architecture)`; the OpenSIPS and rtpproxy pages say that their packages are for x86 machines only.
  - Docs: [Build rtpengine](docs/rtpengine-relay.md#build-rtpengine), [Install the 4.0 packages](docs/opensips.md#install-the-40-packages), [Add rtpproxy to your voice stack](docs/rtpproxy-relay.md#before-you-start-your-sip-server).
- **The eleven `*-sipnab` pages install the package for the machine's architecture.**
  - Was: each "Install sipnab" step fetched `sipnab_<version>_amd64.deb` on any machine.
  - Effect: the step sets `A=$(dpkg --print-architecture)` and names `sipnab_${V}_${A}.deb`.
  - Docs: [OpenSIPS](docs/opensips-sipnab.md#install-sipnab), [Kamailio](docs/kamailio-sipnab.md#install-sipnab), [Asterisk](docs/asterisk-sipnab.md#install-sipnab), [FreeSWITCH](docs/freeswitch-sipnab.md#install-sipnab), [rtpengine](docs/rtpengine-sipnab.md#install-sipnab), [rtpproxy](docs/rtpproxy-sipnab.md#install-sipnab), [Homer](docs/homer-sipnab.md#install-sipnab), [Prometheus](docs/prometheus-sipnab.md#install-sipnab), [fail2ban](docs/fail2ban-sipnab.md#install-sipnab), [TFPS](docs/tfps-sipnab.md#install-sipnab), [vCon](docs/vcon-sipnab.md#install-sipnab).
- **On macOS the TUI sees a terminal that has gone during the wait, not after.**
  - Was: after input it could not read, the wait for a hang-up ran to its timeout, 100 ms or 500 ms, on such a terminal.
  - Effect: the wait ends at the hang-up; Linux behaves as before.

### Security

- **The TypeScript example's lockfile no longer holds an HTTP server.**
  - Was: `@modelcontextprotocol/sdk` 1.x declared `hono`, `@hono/node-server`, `express`, `express-rate-limit`, `cors` and `raw-body`, through which seven of eight advisories came.
  - Effect: `clients/typescript/package-lock.json` goes from 118 entries to 37; no sipnab binary or package contained any of them.

## [0.5.251] - 2026-11-13

### Added

- **A fleet center keeps every heartbeat, answers a member's history, and rebuilds its member list.**
  - Effect: `GET /v1/fleet/members/{id}/history` (scope `inventory`; `from`, `to`, `limit`) answers a member's heartbeats newest first, kept for `--retention-hours`.
  - Effect: at start, a member the store file lacks is taken from the newest row of the history.
  - Limit: the static musl tarballs and the `-noaudio` packages have no history store; there the route answers `501`.
  - Docs: [Keep heartbeat history at the center](docs/fleet.md#keep-heartbeat-history-at-the-center).

### Changed

- **The paths of a fleet center's history files no longer name the members.**
  - Was: releases 0.5.249 and 0.5.250 wrote `member=<id>` into each path, so a directory listing showed member ids without the store key (security-relevant).
  - Effect: the center writes `<store>.parquet/<class>/date=<day>/<first>-<last>-h<16 hex digits>.sealed`, one file for each filing with the rows of every member.
  - Limit: files those two releases wrote keep their paths, with the member ids, until `--calls-retention-days` removes their day.
  - Docs: [The files of the history store](docs/fleet.md#the-files-of-the-history-store).
- **The seven media relay pages carry every part of a how-to.**
  - Effect: the rtpengine, rtpproxy, relay engine and relay statistics pages gained prerequisites, the changes on other systems, or a check with its command.
  - Docs: [rtpengine](docs/rtpengine.md#before-you-start), [rtpengine relay](docs/rtpengine-relay.md#before-you-start-your-sip-server), [rtpproxy relay](docs/rtpproxy-relay.md#before-you-start-your-sip-server), [rtpengine media](docs/rtpengine-sipnab.md#before-you-start), [rtpproxy media](docs/rtpproxy-sipnab.md#before-you-start), [relay engines](docs/relay-engines.md#check-that-it-worked), [relay statistics](docs/relay-statistics.md#check-that-it-worked).

### Fixed

- **A fleet center's history store no longer writes one file per member at each filing.**
  - Was: releases 0.5.249 and 0.5.250 wrote one file per member and filing, up to 2,880,000 files a day for 2,000 members, exhausting inodes.
  - Effect: the center writes one file for each filing and day, at most 1,440 files a day at 60 s, for any number of members.
  - Do: on a center that ran 0.5.249 or 0.5.250, run `find <store>.parquet -type f | wc -l` and `df -i <directory of the store>`.
  - Limit: lowering `--calls-retention-days` to free inodes removes the call records of those days; copy the `date=` directories elsewhere first to keep them.
  - Docs: [The files of the history store](docs/fleet.md#the-files-of-the-history-store).
- **One question to a fleet center's history opens at most 4,096 files.**
  - Was: in 0.5.249 and 0.5.250, `GET /v1/fleet/calls` opened every file its `member`, `from` and `to` ruled in, with no bound.
  - Effect: when more files are ruled in, `complete` is `false` and the new field `files_not_read` counts the files left.
- **The reason a history file was refused for no longer repeats its path.**
  - Was: in 0.5.249 and 0.5.250, a `refused` entry of `GET /v1/fleet/calls` named the file in `file` and again at the start of `reason`.
  - Effect: the reason starts at the layer that refused the file, such as `sealed layer: the file has a record 2 that did not authenticate`.

## [0.5.250] - 2026-11-13

### Changed

- **Five more task pages carry every part of a how-to.**
  - Effect: the vCon export, vcon.store, vCon server and capture stack pages gained prerequisites, the changes on other systems, or a table of export failures.
  - Docs: [Export one observed call as a vCon](docs/vcon.md#before-you-start), [vcon.store](docs/vcon-store.md#before-you-start), [vCon server delivery](docs/vcon-sipnab.md#before-you-start), [vCon server](docs/vcon-server.md#before-you-start-your-sip-server), [capture stack](docs/vcon-harness.md#what-you-need).

### Fixed

- **A terminal interface run whose output terminal goes away exits 129 and no longer panics.**
  - Was: a run that draws on a second terminal lost it, panicked with exit 101 and reported `failed printing to stderr: Input/output error`.
  - Effect: a lost output terminal is a hang-up and the run exits 129; `SIGTERM` and `SIGINT` still exit 0.
- **TLS records behind a gap in a TCP stream are read.**
  - Was: a TLS capture without the two hello segments, read with its key log, printed `0 SIP messages` and `No SIP traffic found.`
  - Effect: a stream resumes at the next TLS record, and the capture-quality line reads `reading resumed at the next SIP message or TLS record behind each`.
  - Limit: the fix needs a build with the `tls` feature.
  - Docs: [When decryption does not work](docs/tls-capture.md#when-decryption-does-not-work).
- **The pages say what the `-noaudio` packages and the static musl build leave out.**
  - Was: the vCon pages said every release package carries the `vcon` feature, and the feature tables listed WAV export under `audio`.
  - Effect: each page names what is left out: live audio playback, WASM plugins, vCon export, Ogg Opus recordings and the fleet history store.
  - Limit: the static musl build also has no eBPF uprobe backend; WAV export works in every build.
  - Docs: [Release artifacts](docs/install.md#release-artifacts), [Debian/Ubuntu (.deb)](docs/install.md#debianubuntu-deb), [Before you start](docs/vcon.md#before-you-start).
- **The capture stack page lists what its scripts need.**
  - Was: `docs/vcon-harness.md` said Docker and Docker Compose were the only prerequisites.
  - Effect: the page names the Piper voice models, the Python `piper` module, `sox`, the Python clients and the conserver the stack does not start.

### Security

- **The TypeScript client's lockfile advanced past seven advisories in `hono` and `@hono/node-server`.**
  - Was: GHSA-3gg2-335m-rxc6, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq, GHSA-46wx-v44x-9hh2 and GHSA-4h7h-rv7c-7m2v cover `hono` 4.13.13; GHSA-jpvv-r467-5p4w and GHSA-qv5m-9pm6-hqp3 cover `@hono/node-server` 2.1.5.
  - Effect: `clients/typescript/package-lock.json` resolves `hono` 4.13.16 and `@hono/node-server` 2.1.6.
  - Limit: no sipnab binary or package contains either; the client connects over standard input and output and starts no HTTP server.
  - Docs: [`docs/mcp-deploy.md`](docs/mcp-deploy.md).

## [0.5.249] - 2026-11-12

### Added

- **A fleet center keeps call history and answers `GET /v1/fleet/calls`.**
  - Effect: `sipnab fleet serve` files its members' call records under `<store>.parquet` every `--calls-flush-secs` (default 60) and keeps them for `--calls-retention-days` (default 90, at most 548).
  - Do: ask with `member`, `from`, `to`, `call_id` and `limit` (default 100, at most 1000), using a `full` token.
  - Limit: only a build with the cargo feature `fleet-store` has it; the static musl tarballs and the `-noaudio` packages answer `501`.
  - Docs: [Keep call history at the center](docs/fleet.md#keep-call-history-at-the-center).

### Changed

- **Three more task pages carry every part of a how-to.**
  - Effect: the MCP server, MCP estate and integrations pages gained prerequisites, a check that runs on one machine, and a table of failures.
  - Docs: [MCP server](docs/mcp.md#before-you-start), [Run MCP across an estate](docs/mcp-estate.md#check-that-it-worked), [Run commands and send alerts](docs/integrations.md#check-that-it-worked).

### Fixed

- **A TLS capture read without a key is no longer reported as holding no SIP.**
  - Was: `sipnab -N -I tls-capture.pcap` with no `--keylog`, `--keylog-fd` or `--tls-key` exited 0 and printed `No SIP traffic found.`
  - Effect: the run counts the TLS application-data records and prints `No SIP traffic was decoded.`, the count, and the command with `--keylog`.
  - Docs: [When decryption does not work](docs/tls-capture.md#when-decryption-does-not-work), [the error reference](docs/errors.md).

## [0.5.248] - 2026-11-12

### Added

- **The HEP listener's address and allowlist have config-file keys.**
  - Effect: `[hep] listen` is the address and `[hep] allow` is the list of admitted sources; `--hep-listen` and `--hep-allow` replace them.
  - Limit: with `-I` the `listen` key is not used and a startup warning names it; a refused value from the file exits with status 1.
  - Docs: [Keep the listener in the config file](docs/hep.md#keep-the-listener-in-the-config-file).

### Changed

- **The listener-only HEP flags are checked after the config file is read.**
  - Effect: flags such as `--hep-senders` are accepted beside a listener that `[hep] listen` starts; without a listener the refusal still exits with status 2.
  - Effect: the refusal names every such flag given and both ways to start the listener; `--hep-rate-limit-per-peer off` and `--hep-auth-mode plain` are no longer refused.

### Fixed

- **A fleet center's store and intake open again after an append that failed.**
  - Was: in 0.5.244 to 0.5.247 a failed append made the next start refuse with `sealed layer: the file has a record <n> that did not authenticate`.
  - Effect: after a failed append the center writes the file again before the next append; until it can, the member gets `503`.
  - Limit: a file already in that state is still refused, and no command reads a part of it.
  - Docs: [Encrypt the center's store](docs/fleet.md#encrypt-the-centers-store).
- **A call record the center's intake took is held once when the store then fails.**
  - Was: in 0.5.245 to 0.5.247 the center answered `503` and left the member's position, so the member sent the record again and the intake held two.
  - Effect: the position moves past the records the intake took, and the center answers them as duplicates.

### Security

- **sipnab uses `rsa` 0.10.0, which fixes the "Marvin" timing side channel [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html).**
  - Was: through 0.5.247, a client with the API key could time the RSA decryption of a vCon it sent over REST or MCP.
  - Effect: private-key operations for `--tls-key`, `--vcon-key` and `--vcon-fetch-decrypt-key` run in constant time and are blinded with system randomness.
  - Do: on an older release, use an EC P-256 recipient key, as the vCon guide advises.
  - Docs: [The vCon guide](docs/vcon.md).
- **A damaged or foreign TLS 1.2 RSA key exchange still yields no keys with `--tls-key`.**
  - Effect: sipnab refuses any decrypted pre-master secret that is not 48 octets; a 512-bit key from old equipment still loads.

## [0.5.247] - 2026-11-11

### Changed

- **Eleven more task pages carry every part of a how-to.**
  - Effect: the pages gained the parts they lacked: prerequisites, the changes on other systems, a check, or a table of failures.
  - Do: change links to `#a-service-that-does-not-start` on the service page to `#when-the-service-does-not-start`.
  - Limit: two G.729 sections are renamed "Check that sipnab finds the tables" and "When a run does not find the tables".
  - Docs: [auth](docs/auth.md#check-that-it-worked), [REST](docs/rest-api.md#before-you-start), [MCP deployment](docs/mcp-deploy.md#before-you-start), [service](docs/run-as-a-service.md#before-you-start), [TLS](docs/tls-capture.md#before-you-start), [tuning](docs/tuning-capture.md#check-that-it-worked), [themes](docs/theme-guide.md#check-that-it-worked), [plugins](docs/plugins.md#check-that-it-worked), [least privilege](docs/least-privilege.md#before-you-start), [G.729](docs/g729.md#before-you-start), [uprobes](docs/uprobe-walkthrough.md#before-you-start).

### Fixed

- **The REST page states the exit status of a bind failure as sipnab returns it.**
  - Was: the page said sipnab exits `1` after `failed to bind API to 127.0.0.1:8080: Address already in use (os error 98)`; it exits `2`.
  - Docs: [When it does not answer](docs/rest-api.md#when-it-does-not-answer).
- **A `--uprobe-tls` run without root no longer suggests `sipnab --setup-caps`.**
  - Was: the run exited 1 with `Permission denied on 'capture source'.` and the hint for a capture on an interface.
  - Effect: it prints `Permission denied attaching TLS probes (--uprobe-tls).`, says that a probe needs root, and names `sudo sipnab -N --uprobe-tls`; the exit status stays 1.
  - Docs: [uprobe walkthrough](docs/uprobe-walkthrough.md#troubleshooting), [Capture SIP over TLS](docs/tls-capture.md#when-decryption-does-not-work).
- **A build without the `tui` feature reads a capture as `-N` does.**
  - Was: `sipnab -I capture.pcap` with no `-N`, in such a build, read the capture, printed nothing and exited 0.
  - Effect: every run prints the lines `-N` prints, and `--json`, `--report` and the other output flags need no `-N`.
  - Limit: `--tui-audit-file` is refused in such a build; builds with `tui`, which every release binary and package is, do not change.
- **`--hep-listen` with a value that is not an address says so.**
  - Was: `--hep-listen x` was refused as a routable address, or failed later with `Failed to bind HEP listener on 'x'`.
  - Effect: the run exits 2 with `HEP listener refuses to start: --hep-listen "x" is not an address. Give it as IP:PORT, for example 127.0.0.1:9060.`
  - Limit: a host name with a port, such as `localhost:9060`, stays refused without an allowlist or a secret; sipnab does not resolve names.
  - Docs: [Start the listener](docs/hep.md#start-the-listener).
- **A HEP listener's log lines name the port it bound.**
  - Was: a listener given port 0, such as `--hep-listen 127.0.0.1:0`, named `127.0.0.1:0` in every line except `HEP listener started on`.
  - Effect: every line a UDP, TCP or TLS listener logs after it binds names the bound address.
- **A key log from other connections is named as the cause when it opens nothing.**
  - Was: with a `--keylog` file written for another connection, sipnab printed `The handshake is missing` although the handshake was in the capture.
  - Effect: the run prints `No key in the key log belongs to a handshake in this capture`, with the counts, and advises the right key log.
  - Docs: [Error messages](docs/errors.md#tls-decryption-and-uprobes).
- **A wrong archive password no longer uses up the inflation ceiling.**
  - Was: the bytes of each wrong-password attempt stayed counted against `--max-gunzip-bytes`, so the run stopped with `decompressing reached the N-byte ceiling` before the right password.
  - Effect: an attempt that is rolled back returns its bytes to the count; each attempt alone still stops at the ceiling.

## [0.5.246] - 2026-11-11

### Changed

- **Breaking for a downgrade: a fleet center and a fleet member write sealed format 2.**
  - Effect: this release reads the format 1 files of 0.5.244 and 0.5.245 and writes the store and the intake again as format 2 at start.
  - Limit: a center put back to 0.5.245 or 0.5.244 refuses to start on the store; a member put back to 0.5.245 moves waiting deliveries to `failed/`.
  - Do: to keep a way back, stop the center and copy `<store>` and `<store>.intake` before the first start of this release.
  - Docs: [Encrypt the center's store](docs/fleet.md#encrypt-the-centers-store).
- **`ghcr.io/normb/sipnab:latest` is the newest release, and `edge` is the newest commit on `main`.**
  - Was: `latest` moved on every push to `main`, so it could be ahead of every release.
  - Do: to keep following `main`, pull `edge`.
  - Docs: [Run from a pre-built image](docs/install.md#run-from-a-pre-built-image).
- **The container image is published for `linux/amd64` and `linux/arm64`.**
  - Was: `docker pull` on an arm64 host failed with `no matching manifest`.
  - Limit: images of 0.5.245 and earlier stay `linux/amd64` only.

### Fixed

- **A fleet center refuses a store or an intake with records removed from its end.**
  - Was: such a file opened without the records, and the center started with a member or a call record fewer and said nothing.
  - Effect: the file is refused with `was cut at its end: it holds <n> of the <m> entries it was written with`.
  - Limit: not detected, as before: the whole file deleted, and an earlier copy of the whole file put back.
  - Docs: [Encrypt the center's store](docs/fleet.md#encrypt-the-centers-store).
- **The container image's user `sipnab` captures live traffic with `--cap-add NET_RAW --cap-add NET_ADMIN`.**
  - Was: only `--user root` worked, because the image's binary carried no file capabilities.
  - Effect: the binary carries `cap_net_raw,cap_net_admin+p`, permitted only, so the image still starts under `--cap-drop ALL`.
  - Docs: [Capture live traffic in the container](docs/install.md#capture-live-traffic-in-the-container).
- **The container image carries a CA bundle.**
  - Was: a TLS HEP sender in the image stopped with `no system CA bundle found` unless `--hep-tls-ca` was given.
  - Effect: the image installs `ca-certificates`, with the bundle at `/etc/ssl/certs/ca-certificates.crt`.
- **Seven task pages state their prerequisites, a check, and what to do on failure.**
  - Effect: each gained the sections it lacked: "Before you start", "Check that it worked" and "When something does not work".
  - Docs: [install](docs/install.md#before-you-start), [triage](docs/first-cli-triage.md#before-you-start), [terminal UI](docs/tui-walkthrough.md#before-you-start), [capture queries](docs/capture-queries.md#check-that-it-worked), [follow a call](docs/follow-a-call.md#check-that-it-worked), [expectations](docs/expectations.md#check-that-it-worked), [call quality](docs/call-quality.md#check-that-it-worked).

### Security

- **rustix moves from 1.1.4 to 1.1.6, for [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486.html) (GHSA-jh2m-fhpj-3vr7).**
  - Was: rustix's xattr functions marked unwritten bytes as initialized when given a zero-length buffer.
  - Effect: `Cargo.lock` holds the fixed release; sipnab's own code calls no xattr function.

## [0.5.245] - 2026-11-11

### Added

- **A fleet member pushes a record of each call that ended badly to the center.**
  - Effect: `[fleet] call_push = "exceptions"` sends calls that ended on a final error response or with a media finding; `all` sends every ended call.
  - Do: set `[fleet] spool_key_file` to a key from `sipnab fleet keygen`, and upgrade the center before the members.
  - Limit: `[fleet] exception_max_per_sec` (default 10) caps the exceptions; a center from 0.5.244 or earlier refuses a call record with `400`.
  - Docs: [Push call records to the center](docs/fleet.md#push-call-records-to-the-center).

### Changed

- **The home page tile for Asterisk and FreeSWITCH is titled "Telephony platform".**
  - Was: the tile was titled "PBX", and the README listed the two guides under "PBX" and "Softswitch".

### Fixed

- **The hint for a `tfps_ctl` without `--json` names the TFPS release that has it.**
  - Was: sipnab said no tagged TFPS release had the JSON mode and told the operator to build TFPS from `master`.
  - Effect: the hint, the TFPS guides and the references name TFPS v0.3.0.
- **sipnab.com meets more of WCAG 2.2 level AA.**
  - Was: a scan of all 145 pages with axe-core found low contrast, unreachable code blocks, close link targets, missing headings, labels and names.
  - Effect: each finding is fixed, and code blocks on the notes pages have the copy button the docs pages have.
- **The home page's "print a report" step prints the report.**
  - Was: `sipnab -N -I sample-call.pcap --report` printed every SIP message of the sample first, 88 lines.
  - Effect: the step adds `--no-cli-print` and prints the report alone.
- **The troubleshooting page names the release that fixed two signal defects.**
  - Was: two sections said to upgrade to "a later release".
  - Effect: they name 0.5.235.
- **`demos/mcp-stdio.sh` runs on bash 3.2, the bash macOS ships.**
  - Was: on macOS the script ended with a syntax error at its `coproc` line.
  - Effect: the script uses two named pipes, and names a missing `jq` or a wrong `SIPNAB_BIN` at once.
- **A packaged service can write a crash report.**
  - Was: the default `[crash] report_dir` was under the home of the `sipnab` user, `/nonexistent`, so a crash reported `os error 30` and wrote nothing.
  - Effect: the default is `$STATE_DIRECTORY` when systemd exports it (`/var/lib/sipnab` for the packaged unit), then `~/.local/state/sipnab`, then the temporary directory.
  - Docs: [Keep crash reports](docs/run-as-a-service.md#keep-crash-reports).
- **Log lines carry no ANSI color codes unless stderr is a terminal.**
  - Was: the log colored its lines whenever `NO_COLOR` was unset, so the journal, `docker logs`, a pipe and a file stored escape sequences.
  - Docs: [Where the log goes](docs/run-as-a-service.md#where-the-log-goes).
- **The `Permission denied on <device>` hint names the cause it can see.**
  - Was: it suggested `sipnab --setup-caps`, `sudo` and `setcap` everywhere, also where `NoNewPrivs` or the bounding set makes them useless.
  - Effect: the hint names `NoNewPrivs`, a bounding set without `CAP_NET_RAW`, or a container, each with the setting that fixes it.
  - Docs: [Live capture says Permission denied](docs/troubleshooting.md#live-capture-says-permission-denied).
- **Removing the `.deb` or `.rpm` stops and disables the service, and an upgrade restarts it.**
  - Was: `apt remove` and `dnf remove` left the process running on a deleted binary, and an upgrade left the old binary running.
  - Limit: a fresh install still neither enables nor starts the service.
  - Docs: [Install with your package manager](docs/install.md#install-with-your-package-manager).
- **An unreadable TLS certificate or key is reported with its flag, path and reason.**
  - Was: an unreadable `--mcp-tls-key` printed the bare path.
  - Effect: the REST, MCP, metrics and HEP listeners report `--mcp-tls-key: <path>: No such file or directory (os error 2)`, with their own flag.
- **A HEP listener's refusal of a routable bind exits 2.**
  - Was: `-L 0.0.0.0:9060` with neither `--hep-auth` nor `--hep-allow` was reported as `Capture source failed to open`, exit 1.
  - Effect: it is refused once while the run is planned, as the REST, MCP and metrics refusals are.
- **The one-line installer installs the `-gnu` build only where `libpcap.so.0.8` is installed.**
  - Was: on a glibc host without it, the first run failed with `libpcap.so.0.8: cannot open shared object file`.
  - Effect: `install.sh` installs the static musl build there and names `libpcap0.8t64` or `libpcap0.8`; it also installs the audio plugin beside the binary.
  - Docs: [Install in one command](docs/install.md#install-in-one-command).

## [0.5.244] - 2026-11-10

### Changed

- **`--api-console` without `--api` is refused at startup.**
  - Was: such a run started, served no console and said nothing.
  - Effect: the run exits with code 2 and a message that names both flags; `[api] console = true` without `--api` is not refused.
  - Docs: [The console without the API](docs/rest-api.md#the-console-without-the-api).
- **Breaking: a fleet center encrypts its store, and needs a key file to start.**
  - Effect: `sipnab fleet serve` seals its store with AES-256-GCM and does not start without `--store-key-file <FILE>`.
  - Do: stop the center, run `sipnab fleet keygen --out /etc/sipnab/center.storekey`, back the file up, add `--store-key-file /etc/sipnab/center.storekey`, and start it.
  - Limit: an older release cannot read a sealed store; `--store-encryption` runs only under `sealed`, and `--store-old-key-file <FILE>` reads a store under an earlier key once.
  - Limit: whole records removed from the end of the store, among those appended since its last rewrite, are not detected.
  - Docs: [Encrypt the center's store](docs/fleet.md#encrypt-the-centers-store).
- **Clearing calls during a live capture asks first.**
  - Was: `F5`, `Ctrl+L`, `i` and `I` discarded dialogs and their RTP streams on one keypress.
  - Effect: a dialog names what the clear discards; `Y` discards, and `N`, `Esc`, `q` and Enter keep.
  - Limit: from a capture file the clear still runs at once.
  - Docs: [Clear confirmation](docs/keybindings.md#clear-confirmation).
- **Below 69 columns the call list keeps From and To and drops timing columns first.**
  - Was: the list dropped From and To at 68 columns and kept every timing column.
  - Effect: `#`, Method, From, To and State stay down to 40 columns.

### Fixed

- **A 7z read that stops reads no later member.**
  - Was: after `--max-gunzip-bytes` or the entry cap was reached, later members were still decoded, and a later password-protected archive still asked for its password.
  - Effect: the ceiling is reported once, nothing after the cap is read, and a read that follows a pointer ends at its member.
- **7z members count toward the entry cap, and a wrong password's entries do not.**
  - Was: a 7z inside a tar or a ZIP could take a walk past the cap of 10,000 entries for one input.
  - Effect: each 7z member and directory is checked as a tar or ZIP entry is; a failed password trial returns its entries.
- **Empty views say what is being shown and how to leave.**
  - Was: seven text views with nothing to show did not end with `Press Esc to return.`, and the empty quality dashboard drew only a table header.
  - Effect: an empty call list during a file load says the file is being read, where it said the file might not contain SIP traffic.
- **The call list drops whole columns in a fixed order, and `Duration` is never cut.**
  - Was: below 59 columns the layout chose which column to shorten on each run, and an 80-column terminal showed `Duratio`.
  - Effect: the row always fits; Source and Destination appear from 85 columns, one column later than before.
- **Status line 3 marks every cut with an ellipsis.**
  - Was: only the view filter was marked; at 80 columns the call flow's mode line ended at `Focus:`.
- **Popups draw no color under `NO_COLOR`, and their selected item meets WCAG 2.2 AA.**
  - Was: the `NO_COLOR` theme kept `selected` gray, and with a color theme the selected text was black at 4.0:1 on the default band.
  - Effect: under `NO_COLOR` a selected item is bold reverse video; with a color theme its text is black or white, whichever contrasts more.
- **The F1 help and the key bindings page list `S` for the call flow.**
  - Was: the call flow opens the relay statistics on `S`, and neither named it there.

## [0.5.243] - 2026-11-10

### Added

- **The REST API can serve a web console at `/console/`.**
  - Effect: a read-only page shows the dialogs sipnab holds, one dialog with its SDP, RTP streams and call legs, and the runtime status.
  - Do: start sipnab with `--api` and `--api-console`, or set `[api] console`, and paste the bearer token into the page.
  - Limit: it is off by default, adds no listener and no access, and loads nothing from another site.
  - Docs: [Web console](docs/rest-api.md#web-console).

### Changed

- **7z archives are read with `sevenz-rust2` 0.25.0, up from 0.24.2.**
  - Effect: a member or block whose decoded size differs from its declared size is rejected.
  - Limit: sipnab reports such an archive as broken, or as a wrong password when the archive is encrypted.

### Fixed

- **Colored text on the TUI status rows meets WCAG 2.2 AA contrast.**
  - Was: against the default band `#303040` the default `bad` red measured 1.7:1 and the default `selected` yellow 2.5:1.
  - Effect: a color below 4.5:1 against `status_bg` is moved toward white or black until it reaches it; a color that passes is drawn as configured.
  - Docs: [theme guide](docs/theme-guide.md).
- **The TUI draws none of its fixed colors under `NO_COLOR`.**
  - Was: the call flow's message classes and selected row, the search match, the text-field cursor, the delta badge and the Call-ID/CSeq rotation still drew color.
  - Effect: under `NO_COLOR` the selected row and the cursor are reverse video, and a search match is bold reverse video.
  - Limit: with a color theme, text on the call flow's selected row is moved to 4.5:1 against the band.
- **An error on the TUI status line starts with `Error:`.**
  - Was: only its color told an error from a notice.
- **The F1 help lists `j`/`k` for four more views, and `Home`/`End` for RTP streams.**
  - Was: the call flow, raw message, RTP streams and stream detail views accepted the keys, and the help named only the arrow keys.
  - Docs: [key bindings page](docs/keybindings.md).

## [0.5.242] - 2026-11-09

### Changed

- **The published binary size ceiling is 25 MB, up from 24 MB.**
  - Was: the x86_64-musl binary measured 24,905,920 bytes at 0.5.241, 259,904 bytes under 24 MB.
  - Docs: [Install](docs/install.md).

### Fixed

- **`GET /v1/dialogs/tail` and `tail_dialogs` no longer lose a dialog that changed after their cursor.**
  - Was: on an `-I` set whose files overlap in time, a dialog could fall behind a cursor already handed out and never be returned.
  - Effect: `next_cursor` reads `v2:<N>`, and a page holds the dialogs changed after it, in the order they changed.
  - Limit: a version-1 cursor still works; a malformed `v2:` cursor is a REST 400 or an MCP `invalid_params`.
  - Docs: [Follow changes with a tail cursor](docs/output-formats.md#follow-changes-with-a-tail-cursor).
- **A dialog summary carries `earliest_message_at`, and `duration_sec` runs from it.**
  - Was: on an `-I` set whose files overlap in time, a duration started at the first message read, not the oldest, and was too short.
  - Effect: `duration_sec`, the Duration columns, the filter DSL's `duration` and the short-call fraud check run from `earliest_message_at` to `latest_message_at`.
  - Limit: `created_at` keeps its meaning, the first message read.
  - Docs: [Which dialog time to read](docs/output-formats.md#which-dialog-time-to-read-updated_at-or-latest_message_at).

## [0.5.241] - 2026-11-09

### Changed

- **MCP over HTTP reads the `Accept` and `Content-Type` of a `POST /mcp` by media type.**
  - Effect: an `Accept` entry weighted `q=0` no longer counts, and a media type that only begins with a required one is answered 406 or 415.
  - Effect: `Accept` split over several header lines is read as one list, and `Content-Type` matches without regard to case.
  - Do: nothing for a client that sends `Accept: application/json, text/event-stream` and `Content-Type: application/json`.
- **The SDP offer/answer timeline compares each SDP with the previous SDP from the same party.**
  - Was: every first answer whose address differed from the offer's was labeled `MediaAnchorChange`, in REST `sdp_timeline`, MCP `get_sdp_timeline` and the TUI.
- **`--analyze` and other output use US spellings.**
  - Effect: the output reads "misdialed", not "misdialled".
- **A TCP or TLS `--hep-listen` stopping at `--duration` or `--count` loses and adds no packet.**
  - Was: a sender that connected just before the `--duration` deadline delivered 0 of 300 packets, and each draining connection could forward one packet past `--count N`.
  - Effect: waiting connections are accepted for up to 1 second each, and `--count N` keeps exactly N packets.
- **`scripts/derive-seccomp-allowlist.sh` reads the audit log where an audit daemon runs.**
  - Was: it read only the kernel log and reported `NO RECORDS` on such a host.
  - Effect: it reads `log_file` from `auditd.conf` and refuses the run when the audit subsystem lost records.
- **The Landlock refusal names the cause.**
  - Was: on a 6.8 kernel without Landlock it said "needs 5.13 or newer".
  - Effect: it names a kernel older than 5.13, a kernel built without `CONFIG_SECURITY_LANDLOCK`, or Landlock missing from `lsm=`.
- **`--strip-secrets` prints what it removed, by kind, and where it wrote.**
  - Was: the line was logged at `info`, so the command printed nothing on success.
  - Effect: it prints, for example, `Stripped 1 Decryption Secrets Block (1 TLS Key Log): in.pcapng -> out.pcapng`, also under `--quiet`.

### Fixed

- **One cap bounds every relay ask about the held calls, on every surface.**
  - Was: the TUI sessions view and `GET /v1/relay/sessions` used a fixed 32, and MCP `query_relay` took `max_calls` with no upper bound.
  - Effect: the cap is the request's `max_calls`, else `--relay-holdings-max`, else 32; above 1024 it is lowered to 1024 and the answer carries `cap_clamped`.
  - Limit: 0 is refused, and `--relay-holdings-max` without `--rtpengine-control` exits 2.
  - Docs: [Choose how many held calls one ask covers](docs/relay-statistics.md#choose-how-many-held-calls-one-ask-covers).
- **`K` in the relay sessions view counts only the asked call's packets.**
  - Was: it added up every captured stream to or from a relay socket, whatever call it belonged to.
  - Effect: streams on the socket that are linked to no dialog are shown apart as `not linked to a dialog N`.
  - Docs: [See whether media reaches the relay](docs/relay-statistics.md#see-whether-media-reaches-the-relay).

### Security

- **rmcp moves from 3.8.0 to 3.9.0, for [RUSTSEC-2026-0462](https://rustsec.org/advisories/RUSTSEC-2026-0462.html) (GHSA-c9f9-cp8h-jcj5).**
  - Was: the advisory covers unbounded response body buffering in rmcp's Streamable HTTP clients, and lockfile scanners reported the version.
  - Effect: sipnab is not affected: it builds only rmcp's server side, and no sipnab feature set enables a client feature.

## [0.5.240] - 2026-11-09

### Changed

- **Every listed rtpengine engine is asked at once.**
  - Effect: engines that do not answer cost one control timeout, not one each.
  - Was: with one live engine and three dead ones, startup reconciliation and `--relay-stats` together took 12.16 to 12.20 s; they now take 4.10 to 4.11 s.
  - Limit: a stream nothing explains is still asked of each engine in turn.
  - Docs: [What an engine that does not answer costs](docs/relay-engines.md#what-an-engine-that-does-not-answer-costs).
- **The reconciliation budget refills: at most 66 control transactions per engine, 33 more an hour.**
  - Was: the 66 were for the whole run, so a node that ran for days never named a call an engine set up later.
  - Effect: the closing line reads `4 control transaction(s) spent; 62 of 66 left in the budget, which refills at 33 per hour`.
  - Docs: [The control-transaction budget, and how it refills](docs/relay-engines.md#the-control-transaction-budget-and-how-it-refills).

### Fixed

- **A root run that drops privileges or chroots reads every file of its `-I` set.**
  - Was: files reached after the drop were skipped with `Permission denied`, or `No such file or directory` under `--chroot`.
  - Effect: the run opens every file before the drop and reads each one through that descriptor.
- **Archive members a root run extracts are read, then removed at exit.**
  - Was: they were extracted as root-only files that the dropped run could neither read nor remove.
  - Effect: they are given to the user the run drops to, or removed before a `--chroot`.
- **TLS secrets embedded in a root-only pcapng input are read before the privilege drop.**
  - Was: the Decryption Secrets Block was read by path after the drop, the read failed, and nothing said so.
- **A `-I` set larger than the open-file soft limit raises it to the hard limit.**
  - Effect: this holds for `--cores` too; above the hard limit the run is refused with exit 2, naming the set and the limit.
- **A signal no longer cuts an rtpengine control question short.**
  - Was: `SIGUSR1` or `SIGHUP` during a read on a control socket made an engine that was about to answer read as one that `did not answer`.
  - Effect: the client reads again with what is left of the timeout, over UDP and over a stream.

## [0.5.239] - 2026-11-08

### Added

- **A dialog summary carries `latest_message_at`, the newest timestamp among the dialog's messages.**
  - Effect: the REST rows, the MCP dialog summaries, the TUI's saved JSON dialogs and the OpenAPI `DialogSummary` carry it as a required [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) date-time.
  - Limit: `updated_at` is unchanged, the timestamp of the message processed last; the live vCon export and the tail cursors keep reading it.
  - Docs: [Which dialog time to read](docs/output-formats.md#which-dialog-time-to-read-updated_at-or-latest_message_at).

### Changed

- **A dialog's duration runs to its newest message, not to the message read last.**
  - Was: on an `-I` set whose files overlap in time, `duration_sec` was measured to the last message read, which can be older than the call's end.
  - Effect: `duration_sec`, the Duration columns, the call report's `Time` line, the filter DSL's `duration` and the short-call fraud check measure to `latest_message_at`.
  - Limit: on a live capture, and on one file whose timestamps only go forward, nothing changes.

### Fixed

- **A root run with `--api-allow-vcon-fetch` or `--mcp-allow-vcon-fetch` reads the `[vcon_fetch]` files before it drops privileges.**
  - Was: it read the credential, decryption key and CA files after the drop and stopped with exit 2 (`Permission denied`) on root-only (`0600`) files.
  - Limit: the credential's permission rule is unchanged.
- **A run with `--chroot` finds and reads the host's CA bundle before it changes root.**
  - Was: a TLS HEP sender without `--hep-tls-ca`, an HTTPS `[vcon_fetch]` store without `ca` and `signer_ca = "system"` stopped with `no system CA bundle found`.

## [0.5.238] - 2026-11-08

### Changed

- **Offline idle compaction sweeps on five-second interval boundaries of the capture's timestamps.**
  - Effect: the first sweep comes 0 to 5 s into a capture rather than 5 s in; the cadence is the same.
  - Limit: a live capture keeps its wall-clock timer.
- **At `--limit`, a SIP message that opens no dialog no longer evicts one.**
  - Was: a response with no CSeq, which opens nothing, evicted the oldest dialog, or counted as a refusal under `--no-rotate`.

### Fixed

- **`--no-rotate` counts a refused dialog once per Call-ID.**
  - Was: `dialogs_refused` and the end-of-run `retention:` line counted every message of a refused Call-ID, so one refused call of five messages read as five.
- **`--cores N` matches `--cores 1` on stream caps, dialog limits, idle compaction and relay media.**
  - Was: `--cores N` could hold N times `--max-streams`, kept other dialogs than `--cores 1` under `--limit`, and compacted idle dialogs once, after the merge.
  - Effect: the merge applies the caps, the rotation and the sweeps as `--cores 1` does, and every worker reads the relay control plane.
  - Limit: a stream evicted at the cap and then sent to again is opened again by `--cores 1` and evicted whole by `--cores N`.
  - Limit: the dialogs match as long as no worker alone held more than `--limit` dialogs.
  - Docs: [What `--cores N` keeps the same as `--cores 1`](docs/tuning-capture.md#what---cores-n-keeps-the-same-as---cores-1).
- **rtpproxy retries are counted per proxy.**
  - Was: a cookie two proxies both used counted as a retry, and `--cores N` counted differently from `--cores 1`.
  - Effect: the 4,096 cookies are remembered per socket and proxy, and `--cores N` counts what `--cores 1` counts.
- **`sdp_origin` no longer joins unrelated calls that reuse one SDP origin.**
  - Was: SIPp calls, which all carry one origin line, were reported as one call's legs on `--correlate`, `--call-tree`, REST, MCP, the TUI and the vCon attachment.
  - Effect: a shared origin counts only when both legs were open at one time and no two dialogs carrying it were open together on one hop.
  - Limit: withheld matches: a parallel fork through one next hop, a spiral over one hop, capture points whose clocks differ by more than the call lasted.
  - Docs: [When an SDP origin counts](docs/follow-a-call.md#when-an-sdp-origin-counts), [What changes for SIPp load tests](docs/follow-a-call.md#what-changes-for-sipp-load-tests).

## [0.5.237] - 2026-11-08

### Added

- **A capture run reports its heartbeat to a fleet center: `--fleet-report-url`.**
  - Effect: with `--fleet-report-url`, `--fleet-report-token-file` and `--fleet-spool-dir`, a run sends its inventory to the center's `POST /v1/fleet/ingest` every `[fleet] heartbeat_secs` (default 30).
  - Do: for a center whose certificate comes from your own CA, add `--fleet-report-ca-file`.
  - Limit: plain HTTP is refused except to loopback; heartbeats wait in the spool while the center is down, at most `[fleet] spool_max_files` (default 2880).
  - Docs: [Make an instance a fleet member](docs/fleet.md#make-an-instance-a-fleet-member).
  - Credit: Requested by Jonathan Hulme ([@digipigeon](https://github.com/digipigeon)), who set out a central sipnab that accumulates data from the fleet's members.
- **A fleet center: `sipnab fleet serve` takes members' heartbeats and says which members went silent.**
  - Effect: members `POST` heartbeats to `/v1/fleet/ingest`; `GET /v1/fleet/members` lists every member, silent after `--silent-after-missed` (default 3) missed intervals.
  - Do: mint each member a token with `--token-scope fleet-report` and the center's `--signing-key-file`; revoke one by adding its id to `--revoked-file`.
  - Limit: the center serves HTTPS with `--tls-cert` and `--tls-key` and refuses plain HTTP except on loopback; members past `--retention-hours` (default 72) are removed.
  - Docs: [Run a fleet center](docs/fleet.md#run-a-fleet-center).
  - Credit: Requested by Jonathan Hulme ([@digipigeon](https://github.com/digipigeon)), who set out a central sipnab that accumulates data from the fleet's members.
- **The REST API and MCP over HTTP can require a TLS client certificate (mutual TLS).**
  - Effect: `--api-tls-client-ca <FILE>` and `--mcp-tls-client-ca <FILE>` name the CAs a client certificate must chain to; `--api-tls-client-auth` and `--mcp-tls-client-auth` take `off`, `optional` or `required`.
  - Effect: `sipnab fleet serve` takes the same settings as `--tls-client-ca` and `--tls-client-auth`.
  - Limit: the certificate does not replace the bearer token, and certificate revocation lists are not read; revoke a client by revoking its token.
  - Docs: [Require client certificates](docs/mtls.md).
- **The fleet inventory shows when each key, token and password file was replaced.**
  - Effect: `GET /v1/inventory` and the MCP `fleet_inventory` tool carry `config.secret_files`: the setting that named each secret file, and the file's `inode` and `mtime`.
  - Limit: neither the path nor anything derived from the contents is reported.
  - Docs: [Check that a key rotation took effect](docs/fleet.md#check-that-a-key-rotation-took-effect).

### Changed

- **Each RTP packet finds its stream with one lookup.**
  - Effect: on the regression gate's 535,000-packet corpus `--cores 1` ran in 0.9827 of the time; the output is byte-identical.
- **A TUI search no longer formats every dialog's addresses.**
  - Effect: one search pass over 10,000 dialogs for a query that matches nothing takes 0.96 ms instead of 2.23 ms; the matches are the same.
  - Docs: [`benches/BASELINES.md`](benches/BASELINES.md).

### Fixed

- **A fleet center no longer panics on a stored heartbeat interval out of range.**
  - Was: a damaged store could stop the center's upkeep.
- **A CA file sipnab cannot read is refused naming the setting that named it.**
  - Was: the refusal held the path and the system's reason alone, such as `/etc/sipnab/ca.pem: No such file or directory (os error 2)`.
- **`sipnab fleet inventory` reports an instance whose HEP a listed collector refuses, and exits `1`.**
  - Was: a collector that refused every packet from a sender with the wrong key left the report `ok`.
  - Effect: the inventory's `hep_listener` carries `refused_sources`, and the report gains the finding `hep_sender_refused`, `refused: authentication (wrong key or HMAC version)`.
  - Docs: [A listed sender the collector refuses](docs/fleet.md#a-listed-sender-the-collector-refuses).
- **`--cores N` rebuilds a Call-ID spread over several host pairs as `--cores 1` does.**
  - Was: on two benchmark captures `--cores 4` reported 84 of 6186 `--report` lines differently, and `--json-dialogs` and the vCon containers differed too.
  - Effect: the join replays every message in the order `--cores 1` read it; `--report`, `--json-dialogs`, `--json-analyze` and the vCon containers match.
  - Limit: `--cores 1` output is unchanged.
- **`--cores N` keeps the engine sightings `--cores 1` keeps.**
  - Was: on an `-I` set whose files overlap in time, which rtpengine requests were kept depended on which worker had which host pair.
  - Effect: the table holds the requests read last: 4 for each dialog `--limit` allows, at most 65,536, and 16 of each call.
  - Limit: no `--cores` run prints the table; the difference showed in the library's `parallel::run_offline_parallel_file`.
  - Docs: [`docs/relay-engines.md`](docs/relay-engines.md).
- **The published `unsafe` count leaves out every block compiled only for tests: 111, not 115.**
  - Was: the homepage, the README and the fault model counted the blocks in two test modules as shipped code.
  - Docs: [fault model](docs/fault-model.md#memory-safety-boundary).

## [0.5.236] - 2026-11-06

### Added

- **sipnab takes each call's rtpengine engine from the ng control traffic it sees.**
  - Effect: the engine the newest `offer` reached answers every question about that call, ahead of the `--rtpengine-engine` SDP map.
  - Effect: a later `offer` at another engine marks a moved call; the sessions view's JSON gains `chosen_by: "ng_offer"` and a `leftovers` list.
  - Do: list the engines sipnab may ask with `--rtpengine-ng-engine '[HOMER-ID] LISTEN-NG'` (repeatable) or `[relay] ng_engines`.
  - Limit: an engine the traffic names that no row lists reads `engine not listed`, and sipnab asks nothing about that call.
  - Docs: [Ask each call's rtpengine engine](docs/relay-engines.md#take-each-calls-engine-from-the-control-traffic).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).
- **Every listed rtpengine engine is asked at startup and for the relay's own counters.**
  - Was: startup reconciliation asked `--rtpengine-control` alone, so media of a call another engine carried from before sipnab started stayed unnamed.
  - Effect: startup logs each engine's answer on its own line and names each Call-ID two engines hold (`Held by several engines:`).
  - Effect: `--relay-stats`, `--relay-stats-interval`, `GET /v1/relay/stats`, `GET /v1/relay/stats/polled`, MCP `relay_stats` and `relay_stats_polled`, and the TUI relay view, each with no call, ask every listed engine.
  - Limit: REST and MCP answers keep `--rtpengine-control`'s answer at the top level and add `engines`, with `unreachable` for an engine that did not answer.
  - Docs: [Name the calls that were up before sipnab started](docs/relay-engines.md#name-the-calls-that-were-up-before-sipnab-started), [Read every engine's own counters](docs/relay-engines.md#read-every-engines-own-counters).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).
- **A question about a call sipnab never saw asks the engine whose list names it.**
  - Was: with engine rules, a call with no `offer` and no SDP seen went to `--rtpengine-control` on every surface but the sessions view.
  - Effect: `--relay-stats-call`, `--relay-compare`, the per-call REST routes and MCP tools, and the TUI call view ask the engine whose `list` names the call, else `--rtpengine-control`.
  - Effect: `--relay-stats-call` names the engine it asked rather than `--rtpengine-control`.
  - Limit: it costs one `list` per listed engine per question, asked one after another; an engine that never answers adds its 2 s timeout.
  - Docs: [Ask about a call sipnab has seen nothing for](docs/relay-engines.md#ask-about-a-call-sipnab-has-seen-nothing-for).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).
- **`engine not listed` suggests the row that would list the engine.**
  - Effect: the message ends with the row to add, for example `--rtpengine-ng-engine '192.0.2.7:2223'` or `ng_engines = ["192.0.2.7:2223"]` in `[relay]`.
  - Effect: the sessions view gives the same row for a leftover session on an engine no row names.
  - Limit: for an engine's HEP copy no row is suggested when the reported `listen-ng` is loopback, `0.0.0.0` or `::`.
  - Limit: sipnab still sends nothing to that address until a row lists it.
  - Docs: [An engine the proxy uses that you did not list](docs/relay-engines.md#an-engine-the-proxy-uses-that-you-did-not-list).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).
- **`--rtpengine-ng-engine` and `[relay] ng_engines` take a bare address.**
  - Effect: `--rtpengine-ng-engine 192.0.2.6` (or `2001 192.0.2.6`) takes the port of `--rtpengine-control`; `IP:PORT` works as before.
  - Limit: a bare address and the same address with that port are one engine and are refused as two rows; an explicit port 0 is refused.
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).
- **The how-to covers sipnab on the proxy hosts of a pair behind a VIP.**
  - Effect: it gives one capture filter for SIP over UDP, TCP and TLS with ng, and `-d any` for engines behind a tunnel.
  - Effect: it names the interface that carries the requests for IP-in-IP, GRE, WireGuard and IPsec, and the ng transports of OpenSIPS 4.0 and Kamailio 6.0.
  - Docs: [sipnab on the SIP proxy's host](docs/relay-engines.md#sipnab-on-the-sip-proxys-host).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).

### Changed

- **The refusal of an engine rule without `--rtpengine-control` says what that engine still answers.**
  - Was: it said the engine answers the relay's statistics, the poll and startup reconciliation, which every listed engine now answers.
  - Effect: the message now starts `{rule} needs --rtpengine-control as well: that engine is asked first`, with the same exit codes.
- **The published binary size ceiling is 24 MB, up from 23 MB.**
  - Effect: the x86_64-musl binary measured 23,811,456 bytes at 0.5.235; the homepage, [Install](docs/install.md) and the build page state 24 MB.
- **Each packet carries its source name without a shared reference count.**
  - Effect: on the regression gate's 535,000-packet corpus on the aarch64 build host, throughput measured 104.4% of the code before the change.
  - Limit: HEP and uprobe sources, which build a name per packet, are unchanged.

### Fixed

- **`-d any` reads packets on a GRE tunnel interface.**
  - Was: a Linux cooked capture (SLL and SLL2) of an IPGRE (778) or IP6GRE (823) interface was dropped whole.
  - Was: every SIP message and ng request a proxy sent through a GRE tunnel was missing from a `-d any` capture.
  - Effect: its protocol field is read as an EtherType, as [RFC 2784 section 2.4](https://www.rfc-editor.org/rfc/rfc2784.html#section-2.4) defines GRE protocol types, so 0x0800 is IPv4.
  - Limit: Netlink, FRAD and radiotap frames, whose protocol field is not an EtherType, are still not read as IP.
- **The how-to's HEP listener examples for sipnab on an rtpengine host start.**
  - Was: `-L 192.0.2.40:9060` without `--hep-allow` or `--hep-auth` is refused at startup, as a listener on an address other than loopback needs one.
  - Effect: the examples now give `--hep-allow` with each engine's address.
  - Docs: [Ask each call's rtpengine engine](docs/relay-engines.md#sipnab-on-an-rtpengine-host).

## [0.5.235] - 2026-11-05

### Added

- **Ask each call's rtpengine engine, chosen from the call's SDP.**
  - Effect: a question about one call goes to the engine the call's newest SDP names, and the answer says which row chose it.
  - Effect: `--relay-holdings`, `GET /v1/relay/holdings`, `query_relay` without a `call_id` and the sessions view ask every engine the map names and name a Call-ID two engines hold.
  - Do: map each engine's SDP media address and port range to its `listen-ng` address with `--rtpengine-engine 'MEDIA-ADDRESS LOW-HIGH CONTROL-ADDRESS:PORT'` (repeatable) or `[relay] engines`.
  - Limit: media no row claims reads `engine unknown (no map row)` and asks no engine; overlapping rows and a rule without `--rtpengine-control` are refused at startup.
  - Docs: [Ask each call's rtpengine engine](docs/relay-engines.md).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).
- **`--rtpengine-trust-sdp-address` asks the SDP media address itself, and `--relay-previous-engine` a moved call's previous engine.**
  - Effect: `--rtpengine-trust-sdp-address <CONTROL-PORT>` sends control queries to the SDP media address, with no map.
  - Effect: `--relay-previous-engine` marks a call that both engines hold `held by several engines`.
  - Limit: with `--rtpengine-trust-sdp-address`, whoever writes SDP on the captured network chooses where sipnab sends `list` and `query`.
  - Limit: it counts an address as an engine's only when it was seen in both a request's SDP and a response's.
  - Docs: [Ask each call's rtpengine engine](docs/relay-engines.md).
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#664](https://github.com/NormB/sipnab/issues/664).

### Fixed

- **`--vcon-fetch -` stops on SIGTERM, SIGINT and SIGHUP while it waits for standard input.**
  - Was: the blocking read started again after the signal, so a run whose standard input stayed open could be ended only with SIGKILL.
  - Effect: a stopped run fetches nothing, not even the uuids on the command line, and exits 0, or 129 after SIGHUP.
  - Effect: a stop signal at the archive password prompt exits 0, or 129 after SIGHUP, instead of 130, which stays the status of Ctrl-C typed there.
  - Docs: [Exit codes](docs/cli-reference.md#exit-codes) now names 129.
- **`-I` refuses a FIFO, a pipe or a device at startup with exit 1.**
  - Was: such an input (`-I /dev/stdin`, a process substitution, a named pipe) never worked, and a run could wait on it with all three signals ignored.
- **A TUI run stops when its terminal goes away, and on SIGTERM, SIGINT and SIGHUP.**
  - Was: a regression in 0.5.234: a TUI whose terminal went away (a closed window, a dropped SSH session) kept running, using CPU, until SIGKILL.
  - Was: the stop flag was ignored before 0.5.234 too: the 0.5.233 TUI, with its terminal still there, keeps running after SIGTERM.
  - Effect: a TUI that loses its terminal exits 129; SIGTERM or SIGINT exits 0 and SIGHUP 129, after restoring the terminal; `-c` runs the same loop.

### Security

- **`rsa` advisory RUSTSEC-2023-0071 is stated as affecting sipnab at low risk, with what to do.**
  - Was: the advisory statements said the `rsa` crate (the Marvin timing side channel, no fixed release) served `--tls-key` alone.
  - Effect: `vex/sipnab.openvex.json` states the advisory `affected`: a client holding the API key or MCP access could time RSA decryptions of a vCon it sends.
  - Do: use an EC P-256 `encrypt_to`/recipient key, or with an RSA key give API, MCP and store access only to trusted parties.
  - Docs: [docs/vcon.md](docs/vcon.md).

## [0.5.234] - 2026-11-05

### Added

- **Relay sessions: what rtpengine holds, and whether media reaches it each way.**
  - Effect: `--relay-sessions`, `--relay-sessions-call <CALL-ID>`, `GET /v1/relay/sessions?call_id=&scan=`, MCP `query_relay` with `sessions: true` and the TUI relay view's `H` list the held calls.
  - Effect: each party's RTP socket reads `never_received`, `stalled` (its `last packet` more than 2 s behind the newest), `flowing` or `not_reported`.
  - Limit: a call with an early media branch shows its counters with no verdict.
  - Limit: sipnab sends only `list` and `query`; a scan of the other held calls is capped at `--relay-holdings-max` (32 by default).
  - Docs: [See whether media reaches the relay](docs/relay-statistics.md#see-whether-media-reaches-the-relay).

### Fixed

- **A root run reads its key and credential files before it drops privileges.**
  - Was: a root run dropped to `nobody` or `--user` first, and a file only root could read stopped it with exit 2 (`Permission denied`).
  - Was: the verifier treated an unreadable revocation list as empty and accepted revoked tokens.
  - Effect: `--api-signing-key-file`, `--mcp-signing-key-file`, `--mcp-token-file`, `--metrics-auth-file`, `--hep-auth-file`, `--hep-tls-ca`, `--tls-key`, `--srtp-keys`, `--dtls-keylog`, `--redact-key-file` and the REST, MCP and metrics certificates and keys are read before the drop.
  - Effect: MCP's report of whether HEP is authenticated no longer says "unauthenticated" for a root-only `--hep-auth-file`.
  - Limit: `--api-revoked-file` and `--mcp-revoked-file` are read again when they change; a run whose drop user cannot read one stops with exit 2 after the drop.
- **`--json-analyze` and `--yang-analyze` exit 1 when their line cannot be produced.**
  - Was: a failure to serialize the analysis was logged and the run exited 0, so at `SIPNAB_LOG=off` there was no line and no reason.
  - Effect: the reason is printed on stderr, no report after it is written, and the run exits 1.
  - Docs: [docs/errors.md](docs/errors.md) lists both messages.
- **A `--redact-map` write that fails part way leaves no map.**
  - Was: the table was written line by line at the path, so a full disk left a partial map that lacks some tokens.
  - Effect: the path holds the whole map or nothing; the write never replaces a file already there, and the file is still created owner-only (0600).
- **`--recommend-block` names only flags that arm a detector on their own.**
  - Was: the advice and the flag's help named `--kill-ua`, which is refused at startup when given alone, and left out `--kill-scanner-detect-only`.
  - Effect: both name `--kill-scanner`, `--kill-scanner-detect-only`, `--fraud-detect`, `--reg-flood` and `--digest-leak`.
- **A refused `--duration` quotes the value as typed.**
  - Was: `--duration five-minutes` was refused as `Invalid duration value: 'five-minute'`, the text left once the unit was taken off.
  - Effect: `--duration` and the `--alert-rule` window and cooldown quote the value exactly as given.
- **SIGHUP stops sipnab cleanly and exits 129, so systemd restarts it.**
  - Was: SIGHUP ended the process at once, with no end-of-run summary and no flush of `-O`, and the packaged unit's `Restart=on-failure` left the service stopped.
  - Effect: SIGHUP runs the same stop as SIGTERM, and a run that would exit 0 exits 129 (128 + 1).
  - Limit: SIGHUP does not reload the configuration.
- **A `--duration` stop reports what had already arrived.**
  - Was: at the deadline a TCP or TLS `--hep-listen` reader stopped without reading what its open connections and the listener's queue held.
  - Effect: the reader reads what the socket has buffered for up to 1 second, and the receive loop reads on for up to 3 seconds.
  - Limit: `--count` and `--autostop` still stop at once.

### Security

- **A saved CSV no longer carries a caller's formula into a spreadsheet (CWE-1236).**
  - Was: the TUI's CSV save and the browser analyzer's CSV export wrote the From and To users as they arrived, so `=1+1` became a live formula.
  - Was: the browser export escaped nothing, so a comma in a From user split its row.
  - Effect: a text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return is written with a leading `'` and quoted.
  - Effect: a field holding a bare carriage return is quoted too; unquoted, it split the row for [RFC 4180](https://www.rfc-editor.org/rfc/rfc4180.html) readers.
  - Limit: the numeric and time columns are written as sipnab formats them.
- **A root run with `--chroot` drops privileges.**
  - Was: every root run with `--chroot` or `[privilege] chroot` stopped with `Failed to drop privileges: User 'nobody' not found` and exit 1.
  - Effect: the drop user's uid and gid are resolved before the chroot, and an empty directory works as the new root.
- **A key file line that does not parse no longer prints its key.**
  - Was: a malformed `--srtp-keys`, `--keylog` or `--dtls-keylog` line, and an SDES `a=crypto` key without `inline:`, printed the key or secret in the error.
  - Effect: each error names the file, the line number and the field that failed (`key`, `salt`, `client_random`, `secret`), and never the value.

## [0.5.233] - 2026-11-04

### Added

- **A fleet inventory: which build, binary and configuration each sipnab instance runs.**
  - Effect: `GET /v1/inventory` and the MCP tool `fleet_inventory` return one record: the build, the running binary's SHA-256, configuration digests, privilege drop, uptime and capture counters.
  - Limit: no configuration value and no command-line argument is in the answer; a secret in either changes a digest and never appears.
  - Do: `signature.state` is always `unverified`, so compare `binary.sha256` with the release's attested `SHA256SUMS.txt`.
- **`sipnab fleet inventory` reads the inventory of every instance in a hosts file.**
  - Effect: it prints one row per instance with its state (`ok`, `refused`, `unreachable` or `incompatible`) and the findings `version_mismatch` and `unlisted_hep_sender`.
  - Do: name one `[[host]]` table per instance (`name`, `url`, `token_file`, optional `ca_file`) in `--hosts <FILE>`; `--json` prints the whole report.
  - Limit: `--timeout <SECS>` (1 to 300, default 10) bounds each instance; an instance that is down is listed as `unreachable`.
  - Effect: it exits `0` when every instance answered with no finding, `1` otherwise, and `2` when the hosts file cannot be used.
  - Docs: [Manage many sipnab instances](docs/fleet.md).
- **A token scope for the inventory: `--token-scope inventory`.**
  - Effect: it reaches `GET /v1/inventory` and nothing else, so a fleet controller does not hold a `full` token, which reads every call.
  - Limit: `full`, `actions` and `admin` reach the inventory too; sipnab refuses to mint the scope for MCP, where a `read` token reaches `fleet_inventory`.
- **The OpenSIPS topology-hiding mappings can be listed, one row each.**
  - Effect: `GET /v1/th-mappings`, the MCP tool `th_mappings` and `--th-mappings` return every mapping from `E_SIPNAB_TH_MAP` events, conflicts first.
  - Effect: each row holds the caller-side and callee-side Call-IDs, the state (`conflict`, `pending` or `joined`) and whether each leg is captured.
  - Do: narrow the REST and MCP answers by `call_id` (either leg) and `state`; `--th-mappings` prints at the end of a headless `--hep-listen` run.
  - Limit: the route and the tool exist in a build with the `hep` feature.
- **The topology-hiding legs held are counted by status on every status surface.**
  - Effect: REST `/v1/stats` and MCP `capture_status` carry `th_callid`: legs held that are `decoded`, `no_secret`, `undecodable`, `unmatched`, `mapped` or `conflict`, and `undecoded_with_peer`.
  - Effect: Prometheus carries the same counts as `sipnab_th_callid_legs{status}` and `sipnab_th_callid_undecoded_with_peer`, with no per-call label.
- **Each correlated leg says whether it is a topology-hiding leg and how that leg stands.**
  - Effect: every leg on `--correlate`, `--call-tree`, REST `/v1/dialogs/{call_id}/correlated` and `/tree`, and MCP `find_correlated` and `get_call_tree` carries its own `th_callid`.
  - Was: only the source of a `/correlated` answer had one.
- **The relay statistics a `--relay-stats-interval` poll obtains are readable over REST and MCP.**
  - Effect: `GET /v1/relay/stats/polled` and the new MCP tool `relay_stats_polled` return the newest reading, with `origin: "polled"`, `interval_secs`, `obtained_at` and `age_secs`.
  - Effect: `outcome` is `ok`, `no_reading_yet` or `not_polling`.
  - Limit: neither sends anything to the relay, so neither needs `--api-allow-relay-query` or `--mcp-allow-relay-query`; starting a poll stays CLI only.
  - Docs: [Read the newest poll without asking again](docs/relay-statistics.md#read-the-newest-poll-without-asking-again).
- **A `DUAL-LICENSE` notice ships with the license texts.**
  - Effect: it states that sipnab is MIT OR Apache-2.0 at the user's option and names `LICENSE-APACHE`, `LICENSE-MIT` and `LICENSES/`.
  - Effect: it is in the crate, the `.deb` (`/usr/share/doc/sipnab/`) and the release tarballs.
- **New how-to pages for relay statistics and call quality.**
  - Effect: the relay page shows each relay flag, `/v1/relay/` route, MCP tool and TUI key in use against rtpengine 12.5.1, with the refusals and exit codes.
  - Effect: the quality page covers MOS, R-factor, jitter and loss, `--quality-interval`, the TUI dashboard (`D`), `GET /v1/streams?mos_below=`, the `[quality]` thresholds and `--on-quality-exec`.
  - Docs: [docs/relay-statistics.md](docs/relay-statistics.md), [docs/call-quality.md](docs/call-quality.md).
- **New guides for HEP in both directions, captures inside archives and least-privilege capture.**
  - Effect: the HEP guide receives from OpenSIPS 4.0 and Kamailio 6.1 with a shared secret, over TCP and TLS, and forwards to heplify-server.
  - Limit: OpenSIPS's `proto_hep` has no setting for the HEP auth key, so a listener with `--hep-auth-file` refuses every OpenSIPS copy as `auth_missing`.
  - Effect: the archives guide reads tar, password-protected ZIP and 7z, with the password from a file, stdin, a systemd credential or the REST `Sipnab-Archive-Password` header.
  - Limit: the least-privilege guide covers `--setup-caps`, `--chroot`, `--sandbox` and `--seccomp`; it did not run a Landlock-confined run or an enforcing seccomp filter.
  - Docs: [Collect and forward HEP](docs/hep.md), [Read captures from tar, ZIP and 7z archives](docs/archives.md), [Capture with the least privilege](docs/least-privilege.md).
- **New how-to pages for capture queries, multi-leg calls, expectation suites and running as a service.**
  - Effect: the query page takes one question per section for `--count-by`, `--rates-by`, `--talkers`, `--timeline`, `--endpoint-ip`/`--endpoint-user`, `--compare-dialogs`, `--compare-captures`, `--find-in-files`.
  - Effect: the multi-leg page gives per-server steps that turn a timing guess into an exact match, and says which servers send [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) `Session-ID`.
  - Effect: the expectations page covers the `--expect` suite file, the exit codes a pipeline reads and `lint_errors` rules with `.sipnablint`.
  - Effect: the service page covers the packaged unit, a REST API drop-in, logs, signals, crash reports and health checks, from the 0.5.232 arm64 `.deb`.
  - Docs: [Answer questions about a capture](docs/capture-queries.md), [Follow one call across its legs](docs/follow-a-call.md), [Fail a build on what a capture shows](docs/expectations.md), [Run sipnab as a service](docs/run-as-a-service.md).
- **New pages and sections for the OpenSIPS mapping, listener security and integrations.**
  - Effect: the mapping how-to changes the OpenSIPS script only; OpenSIPS 3.1.0 to 4.0.2 have what it needs, and it ran on 4.0.2, 4.0.1 and 3.6.9.
  - Effect: "Secure every listener" in [docs/auth.md](docs/auth.md) covers the four listeners' credentials, TLS flags, config keys and refusal exit codes.
  - Effect: troubleshooting gains a service that does not start, live capture `Permission denied` by cause, TLS handshake failures and crash reports under a service.
  - Docs: [Have OpenSIPS send the mapping](docs/opensips-sipnab.md#have-opensips-send-the-mapping), [Run commands and send alerts on sipnab's events](docs/integrations.md).
- **Capture pages and recipes cover SCTP, the `--srtp-keys` file format, replay and rotation.**
  - Effect: [Tune capture on a busy server](docs/tuning-capture.md) reads the interface's counters (`GET /v1/runtime`, MCP `runtime_stats`) and shows the refusals of `-B 0` and `--snaplen 0`.
  - Effect: [Encapsulations](docs/encapsulations.md) gains SIP over SCTP, which sipnab has read since 0.5.28.
  - Effect: [Capture SIP over TLS](docs/tls-capture.md) documents the `--srtp-keys` file format, `--strip-secrets` and the three `--pcap-export-mode` values.
  - Effect: new recipes [Start a live capture](docs/examples.md#start-a-live-capture) and [Replay a capture at its original pace](docs/examples.md#replay-a-capture-at-its-original-pace) cover `--replay`.
  - Effect: the rotation recipes show `--split duration:N`, `--split-keep`, and the ceilings `--max-gunzip-bytes` and `--max-metadata-file-bytes`.

### Changed

- **`--correlate` and `--call-tree` print a `TH` column.**
  - Effect: it is the last column and holds each leg's `th_callid`, `-` for a leg that is not hidden.
  - Do: update a script that splits those tables by column position and reads the last column.
  - Limit: the JSON adds `th_callid` to each leg and keeps every other field.
- **Existing pages gain task steps, worked examples and real output.**
  - Effect: `docs/tui-walkthrough.md` shows the call-list views 0.5.177 added and every field of the filter dialog.
  - Effect: `docs/filter-dsl.md`, `docs/sip-lint-rules.md`, `docs/plugins.md` and the cookbook gain worked examples, a `[diagnosis]` threshold table and a recipe for transferred calls (REFER).
  - Effect: the install page says what each install path does when it fails; the Docker image is `linux/amd64` only and `latest` follows `main`.
  - Effect: [docs/vcon.md](docs/vcon.md), [docs/rest-api.md](docs/rest-api.md), [docs/mcp-deploy.md](docs/mcp-deploy.md), [docs/mcp.md](docs/mcp.md) and [docs/prometheus-sipnab.md](docs/prometheus-sipnab.md) gain task steps.
  - Limit: [docs/vcon.md](docs/vcon.md) records that no SCITT transparency service has accepted a statement in a test.

### Deprecated

- **`--mcp-sampling-budget` has no effect, and now says so.**
  - Was: its help said sipnab would ask the connected client's model to narrate alerts within an hourly budget; sipnab never sent such a request.
  - Effect: the flag is still accepted; the run warns at startup that it has no effect, and its help and the CLI reference say the same.
  - Limit: no value of it, `0` included, sends any observation to a model; a later release removes it.
  - Docs: [SEP-2577](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2577) (merged 2026-05-15) deprecates MCP sampling.

### Removed

- **Library (breaking): the MCP sampling governor.**
  - Effect: `SipnabMcp::with_sampling_budget`, `SipnabMcp::with_client_sampling`, `SipnabMcp::may_sample`, `mcp::sampling::Governor` and `mcp::sampling::Refusal` are gone.
  - Limit: `mcp::sampling::sanitize`, `render` and `UNTRUSTED_PREAMBLE` stay.

### Fixed

- **A run that starts the terminal UI with a `[[vcon.rule]]` says the rule writes nothing.**
  - Was: the TUI runs no vCon exporter, so the rule wrote no container and said nothing.
  - Effect: the run logs a warning that names each rule, and status line 1 shows `vCon rules: not written here, use -N`.
  - Do: add `-N` to write the containers.
- **Switching persistence off over `POST /v1/persistence` stops every writer of call content.**
  - Was: the gate paused the vCon exporter alone; a run with `-O` went on writing every captured packet to its pcap.
  - Effect: `-O` writes no packet captured while the gate is closed, and the run says at its end how many the pcap left out.
  - Effect: `--export-audio` writes no WAV behind a closed gate, and `authorized` counts `-O`, `--export-audio` and `--mcp-file-root`.
  - Effect: `export_capture`, `export_audio`, `build_evidence_package`, `generate_repro` and `shutdown_server`'s `save_to` are refused while it is closed.
  - Limit: the gate does not cover what leaves the host over the network, the TUI's own save, `--evidence-out`, and the audit and journal files.
- **The Linux gnu tarballs, `.deb` and `.rpm` ship the audio plugin again.**
  - Was: from 0.5.118 to 0.5.232 the `x86_64` and `aarch64` `-linux-gnu` tarballs, the `.deb` and the `.rpm` carried no `libsipnab_audio`.
  - Was: the packages had no libasound (`.deb`) or alsa-lib (`.rpm`) Recommends, so RTP playback could not load its backend on an installed gnu build.
  - Limit: the macOS tarballs were not affected.
- **A `[[vcon.rule]]` writes its containers on a run that also serves `--api` or `--mcp`.**
  - Was: the rule wrote nothing and printed nothing, and `GET /v1/persistence` answered `{"authorized":false,"enabled":false}`.
  - Effect: a rule authorizes the gate as a flag does, so `POST /v1/persistence` can close and reopen it.
- **A TFPS ban whose answer sipnab could not read is held in doubt.**
  - Was: a timeout or unreadable answer was journaled as `failed`, so the ban stood in TFPS and every unban answered `409`.
  - Effect: the outcome is journaled as `unknown`; `sipnab --journal-show` lists it with its address, caller and time.
  - Do: unban the address over REST or MCP as the caller who asked, or with an `admin` token; TFPS's answer settles the doubt.
  - Limit: only a `tfps_ctl` that never started is still `failed`; a revert whose answer is lost is held in doubt the same way.
  - Limit: sipnab reads the JSON contract of sippulse/tfps `e7ee57a` and later, where every time is epoch seconds.
- **An MCP server over HTTP no longer refuses the flags that write to standard output.**
  - Was: `--json`, `--report`, `--relay-stats-interval` and every other stdout-writing flag beside `--mcp` were refused with `--mcp uses stdout for the JSON-RPC wire`.
  - Effect: with `--mcp-transport http`, a headless run can poll the relay with `--relay-stats-interval` and serve its readings over MCP.
- **Two rtpengine control clients in one run no longer send the same cookie.**
  - Was: each client counted from its own clock reading, and rtpengine replays its cached reply to a cookie seen in the last 30 to 60 seconds.
  - Was: a reused cookie got the answer to the other client's question.
  - Effect: every client draws from one sequence per process.
- **Every published list of correlation strategies, methods and topology-hiding statuses names all of them.**
  - Was: the references, the OpenAPI and MCP schema descriptions, `--call-tree`'s help and the man page kept the lists from before 0.5.232.
  - Effect: they list the `th_callid_mapping` strategy, the `mapping` method and the `mapped` and `conflict` statuses.
- **The docs and `--help` name all three commands sipnab sends rtpengine.**
  - Was: they said sipnab sends only `list` and `query`; since `--relay-stats` (0.5.169) the same control client also sends `statistics`.
- **The TUI help and three pages say `Shift+P` plays Opus as well as G.711.**
  - Was: playback has decoded Opus all along, and the `F1` help, the walkthrough, the key reference and the features page named G.711 alone.
- **The log line of a run that keeps audio no longer names `export_audio`.**
  - Was: it said retention was on "so the MCP export_audio tool can decode it" on every run that kept audio.
  - Effect: it says the run can decode the audio it captures.
- **A release build stays reproducible on a host that configures a compiler wrapper.**
  - Was: with sccache as `build.rustc-wrapper`, the sccache server's clock set `__DATE__` and `__TIME__`, so two builds of one commit differed.
  - Effect: `scripts/reproducible-build.sh build` runs cargo with `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` and their `CARGO_BUILD_` forms set to the empty string.
- **Relay and rtpengine pages match what the relay reports and what sipnab sends.**
  - Was: the cookbook's relay recipes captured without `sudo` and read `created` and `destroyed` counters rtpengine 12.5.1 does not publish.
  - Effect: "Ask a relay what it is still holding" uses `--relay-holdings` and the session counters the relay reports.
  - Was: the multi-relay REST recipe in `docs/rtpengine.md` expanded its `Authorization` header unquoted, and every query answered `401`.
  - Effect: `docs/rtpengine-sipnab.md` says that naming calls is never on a timer; `--relay-stats-interval` polls for statistics.
- **Media and audio pages name the tools, sections and builds as they are.**
  - Was: `docs/mos-and-codecs.md` said `rtp_stats` carries `endpoint_reported` and the MOS delay; `media_diagnostics` carries both.
  - Effect: the walkthrough and the filter reference name the section `Reported by far end (RTCP XR)`; the cookbook's `media_diagnostics` sample carries `expedited`.
  - Was: the cookbook said no flag writes a WAV file (untrue since 0.5.231) and that G.729 cannot be recovered (untrue since 0.5.222).
  - Effect: the audio recipe covers `--export-audio` and `GET /v1/dialogs/{call_id}/audio`.
  - Effect: `docs/rtpproxy-sipnab.md` shows the warning for retried rtpproxy commands, and `docs/g729.md` says which builds decode G.729.
- **HEP instructions match OpenSIPS, Kamailio, FreeSWITCH and sipnab.**
  - Was: the recipes page configured OpenSIPS with `siptrace`, `sip_trace()` and `opensipsctl`, which OpenSIPS 3.6.9 and 4.0.2 do not have; their module is `tracer`.
  - Was: the estate page put `version` and `transport` inside a `tracer` URI, which both refuse at startup (`Invalid key <version> in trace id!`).
  - Was: the estate page told Kamailio users to add a second `duplicate_uri`, which replaces the first; FreeSWITCH's `capture-server` belongs in `sofia.conf.xml`.
  - Was: the recipes page said a TCP or TLS `--hep-send` loses the packet that finds a break; since 0.5.226 it queues and replays.
  - Effect: troubleshooting shows the end-of-run line with `queued`, `replayed` and `dropped`, and its refusal table gains `hmac_bad_format` and `hmac_replay`.
- **Capture, archive and privilege recipes run as written.**
  - Was: troubleshooting and the CLI reference listed ZIP and 7-Zip among the formats sipnab skips; it reads them since 0.5.187.
  - Was: `sudo sipnab -N -d eth0 --user sipnab --chroot /var/empty` fails on Debian and Ubuntu, which have no `/var/empty`, and on any empty directory.
  - Effect: the recipe runs as an ordinary user after `--setup-caps` and names a directory that holds `etc/passwd`.
  - Was: the single-user live recipe set capabilities `=eip`; `--setup-caps` sets `cap_net_raw,cap_net_admin+ep`, and the recipe now uses it.
- **Cookbook recipes for failed calls, call reports, the linter and analysis are corrected.**
  - Was: "Find every failed call" said the `/v1/dialogs` summary carried no status code; it now leads with `--count-by response_code` and names `final_status_code`.
  - Was: "Generate a call report" said `-N` is required with `--call-report`, which implies it.
  - Was: "Check a capture against the RFCs" said the linter reads [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) only.
  - Was: the analysis recipe said SIP outside `--portrange` analyzes cleanly; the analysis reports it as incomplete with a `[BLIND]` finding.
  - Was: `docs/mcp-estate.md` said `X-Call-ID` correlates with no configuration; since 0.5.186 `[sip] xcid_headers` must name the header.
- **Service and deployment recipes run as written.**
  - Was: the cookbook's unit had no `User=` and ran as root; it now runs as `User=sipnab` with ambient capabilities.
  - Was: `docs/mcp-deploy.md` granted capture with `setcap` to units that set `NoNewPrivileges=true`; the units now grant `AmbientCapabilities`.
  - Was: its token file was root-only for a unit that runs as `sipnab`; the file is now `root:sipnab` mode 640.
  - Effect: the REST, MCP and metrics TLS examples pass `--user sipnab` with files mode 640.
  - Was: the `[crash]` section said release builds abort without unwinding; they unwind since 0.5.228, and its example `report_dir` is now `/var/lib/sipnab`.

## [0.5.232] - 2026-11-03

### Added

- **The two legs of a call through OpenSIPS topology hiding are joined exactly.**
  - Effect: given the secret, sipnab decodes the hidden Call-ID and reports the join as strategy `th_callid_decoded`; a join also needs matching From tags.
  - Effect: a hidden leg's answer on `--correlate`, REST `/v1/dialogs/{call_id}/correlated` and MCP `find_correlated` carries `th_callid` (`decoded`, `no_secret`, `undecodable` or `unmatched`).
  - Do: name the secret's file in `[sip] th_callid_secret_file`, or opt in to `th_callid_secret = "opensips-default"`, which is public.
  - Limit: needs a `tls` build, which every release package is; the secret file is refused when world-readable and is never printed or logged.
  - Docs: [Calls through topology hiding](docs/opensips-sipnab.md#calls-through-topology-hiding).
  - Credit: Requested by Jonathan Hulme ([@digipigeon](https://github.com/digipigeon)) in [#617](https://github.com/NormB/sipnab/issues/617), which this closes. The request set out the deployment, the acceptance criteria and the questions this design answers.
- **OpenSIPS can tell sipnab which Call-IDs belong to one call, with no secret.**
  - Effect: an OpenSIPS script raises one `E_SIPNAB_TH_MAP` event per call, sipnab receives it on `--hep-listen`, and the legs join as strategy `th_callid_mapping`.
  - Effect: `/v1/stats` and MCP `capture_status` report counts under `th_mappings`; Prometheus has `sipnab_th_mapping_events_total{outcome}`, `sipnab_th_mappings_expired_total`, `sipnab_th_mappings_held` and `sipnab_th_mappings_pending`.
  - Limit: events are accepted only from `--hep-allow` senders, else refused as `event_sender_not_listed`; an event that contradicts a mapping is refused and marks it `conflict`.
  - Limit: sipnab holds at most `[sip] th_mapping_max` mappings (100000), drops one after `[sip] th_mapping_ttl_secs` (300); events are UDP only, so `-I` has none.
  - Docs: [Have OpenSIPS send the mapping](docs/opensips-sipnab.md#have-opensips-send-the-mapping).
  - Credit: Requested by Jonathan Hulme ([@digipigeon](https://github.com/digipigeon)) in [#617](https://github.com/NormB/sipnab/issues/617), which this closes. The request set out the deployment, the acceptance criteria and the questions this design answers.
- **A run that captures and listens for HEP with `--hep-allow` says what its filter drops.**
  - Effect: a run that may be receiving `E_SIPNAB_TH_MAP` mappings for SIP on the wire says so at startup and names a filter that keeps it.
  - Limit: the default stays: with no filter of its own, such a run takes media only off the interface.
- **Every correlation says how it was made.**
  - Effect: each leg on `--correlate`, `--call-tree`, REST `/correlated` and `/tree`, MCP `find_correlated` and `get_call_tree`, and the vCon `sipnab-related-legs` attachment carries `method`.
  - Effect: `method` is `decoded`, `mapping`, `header`, `sdp` or `timing` (the guess).
  - Effect: the TUI call flow's status line names the call's other legs by method, for example `Legs: 1 decoded, 1 timing`.

### Changed

- **Library (breaking): `pipeline::PacketAction::ThMapping` and `capture::packet::HepOrigin::json_event` are new.**
  - Effect: code that matches every `PacketAction` variant needs an arm for the mapping event, which `DialogStore::apply_th_mapping` applies.
  - Do: set `json_event: false` where code builds a `HepOrigin` for HEP.
- **`--correlate` and `--call-tree` print a `Method` column.**
  - Effect: it sits after `Strategy` and holds the new `method` field.
  - Do: update a script that splits those tables by column position.
  - Limit: the JSON adds `method` and, on `--correlate`, `th_callid`, and keeps every other field.
- **The eBPF capture backend (`bpf` feature) moves from `aya` 0.14 to 0.15.**
  - Effect: the backend fails the attach, naming the CPU, when a ring cannot be opened or published; it keeps the two-page rings.

### Fixed

- **MCP `find_correlated` and REST `CorrelatedLeg` schemas describe a leg with the same text.**
  - Was: the two schemas described `call_id`, `strategy`, `identifier_match` and `observed_gap_ms` differently.
  - Limit: the answer each returns is unchanged.
- **A message that declares `application/sdp` and sends no body is no longer marked `(SDP)`.**
  - Was: an empty body is no session description: an INVITE with `Content-Length: 0` is a delayed offer ([RFC 3261 section 13.2.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.2.1)).
  - Effect: its label reads `INVITE` on every surface, and its JSON says `has_sdp: false`.
- **An SDP part inside a nested multipart body is read.**
  - Was: sipnab read the top level only, so SDP inside a nested part linked no media; [RFC 5621 section 4.2](https://www.rfc-editor.org/rfc/rfc5621.html#section-4.2) requires parsing nested parts.
  - Effect: the first `application/sdp` part in body order, depth first, is the message's SDP, to four levels of nesting below the message's own `multipart`.
- **An SDP body sent with no `Content-Type` links its media.**
  - Was: such a message was labeled `(SDP)` when its body starts `v=`, but its RTP was not bound to the call.
  - Effect: [RFC 3261 section 20.15](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.15) requires the header and some peers omit it; the SDP reader and the label now apply one rule.
  - Limit: a body declared as another type is still that type and links nothing.
- **Calls correlate by the SDP origin of a multipart body.**
  - Was: the SDP-origin strategy (score 90) parsed every body as SDP whatever its type, so a `multipart/mixed` body (SIP-I, SIPREC) never yielded an origin.
  - Effect: it reads each message's SDP by the rule the media links use.
- **Breaking: `--expect` exits 3 when a rule fails, not 1.**
  - Was: 0.5.231 exited `1` for a failed rule, the same code as a run that failed.
  - Effect: the MCP `evaluate_expectations` report gives a failed suite `exit_code` 3 with `schema_version` 2.
  - Do: change a pipeline that tests for exit `1` after `--expect` to test for `3`.
  - Limit: `0` for a suite that passed and `2` for one that judged nothing, or one sipnab cannot read, are unchanged, and so is `verdict`.
- **Every exit code is documented.**
  - Effect: the CLI reference, the man page and the error reference list `101` (sipnab panicked) and `130` (Ctrl-C at the archive password prompt).
- **A message that stops a run is printed even with `SIPNAB_LOG=off`.**
  - Was: 34 of them went out only as `ERROR` log lines, so with logging off the run exited 1 or 2 and said nothing.
  - Effect: each is printed on stderr once, without the timestamp and level, at every log level.
  - Do: update a script that read the `ERROR` level and the module name off these lines.

## [0.5.231] - 2026-10-27

### Added

- **`--call-tree <CALL-ID>` prints every leg of one call as a tree.**
  - Effect: it shows the legs matched by an identifier, their own matches and the legs a timing guess suggests, each with its strategy and score.
  - Effect: under `--json` it prints the answer `GET /v1/dialogs/{call_id}/tree` returns; a Call-ID the run did not track exits 1.
  - Docs: [Every leg of one call](docs/cli-reference.md#every-leg-of-one-call).
- **`--correlate <CALL-ID>` prints the other legs of one call.**
  - Effect: each leg carries the strategy that matched it: an identifier the legs share, or a timing guess with the gap between the two calls.
  - Effect: under `--json` it prints the answer `GET /v1/dialogs/{call_id}/correlated` returns.
  - Limit: a call with no other leg prints none and exits 0; a Call-ID the run did not track exits 1.
  - Docs: [The other legs of one call](docs/cli-reference.md#the-other-legs-of-one-call).
- **`--compare-dialogs <CALL-ID-A> <CALL-ID-B>` puts two calls side by side.**
  - Effect: it prints state, final response code, message count and methods, the fields that differ marked, and each call's diagnosis hints.
  - Effect: under `--json` it prints the answer `GET /v1/dialogs/compare` returns.
  - Limit: a Call-ID the run did not track exits 1, and one Call-ID instead of two exits 2.
  - Docs: [Two calls side by side](docs/cli-reference.md#two-calls-side-by-side).
- **`--endpoint-ip <IP>` and `--endpoint-user <USER>` print everything one endpoint did.**
  - Effect: they print its dialogs by method and state, call outcomes, registration, banners, media and most recent dialogs, `--top` of them.
  - Effect: under `--json` they print the answer `GET /v1/endpoints` returns.
  - Limit: an address that does not parse, or both flags at once, exits 2.
  - Docs: [Everything one endpoint did](docs/cli-reference.md#everything-one-endpoint-did).
- **`--export-audio <CALL-ID>` writes one call's decoded RTP audio to a WAV file.**
  - Effect: the file is mono for one stream and stereo for two; the summary says when the file holds less than the call.
  - Do: name the file with `--export-audio-out <FILE>`; the default is the Call-ID made safe for a file name with `.wav` added.
  - Limit: an existing file is never replaced; the export holds the call's audio payload for the run, as `--retain-audio` does.
  - Docs: [One call's audio as a WAV file](docs/cli-reference.md#one-calls-audio-as-a-wav-file).
- **`--vcon-validate <FILE>` checks a vCon container file against the vendored schema.**
  - Effect: it exits 0 when the container is valid, 3 when it is invalid, and 1 when the file cannot be read or validated.
  - Effect: it needs no capture; under `--json` it prints the answer `POST /v1/vcon/validate` returns.
  - Docs: [Check a vCon file against the schema](docs/cli-reference.md#check-a-vcon-file-against-the-schema).
- **`--compare-captures <A> <B>` compares two capture files.**
  - Effect: for each dimension it prints the dialogs per value in A and B and the change, largest movement first, cut at `--top`.
  - Do: choose the dimensions with `--compare-dimensions` (`state` and `response_code` by default); no `-I` is needed.
  - Effect: under `--json` it prints the answer `GET /v1/captures/compare` returns.
  - Limit: the same file twice exits 2, and a file that yields no dialogs exits 1.
  - Docs: [Compare two captures](docs/cli-reference.md#compare-two-captures).
- **`--find-in-files <PATH>...` finds which capture files hold the dialogs the run's filter selects.**
  - Effect: it prints each file with a match, the count and the first matching Call-ID, and every file it could not read.
  - Do: select with `--filter`, a diagnostic alias such as `--problems`, or `--since`/`--until`; a directory stands for the capture files directly in it.
  - Limit: it exits 0 when it read every file, 1 when it did not, and 2 with no filter.
  - Effect: under `--json` it prints the `sweep` the MCP `find_in_captures` tool reports.
  - Docs: [Find the files that hold a call](docs/cli-reference.md#find-the-files-that-hold-a-call).
- **`--expect <FILE>` fails a build on what a capture shows.**
  - Effect: it judges the capture against an expectation suite (`sipnab.expect.toml`) and prints each rule's verdict.
  - Effect: it exits `0` when every rule that ran passed, `1` when one failed, `2` when none ran or the suite has a defect.
  - Effect: under `--json` it prints the report the MCP `evaluate_expectations` tool returns.
  - Docs: [Fail a build on what a capture shows](docs/cli-reference.md#fail-a-build-on-what-a-capture-shows).
- **Every JSON message object carries `has_sdp`.**
  - Effect: it is `true` when the message carries SDP by the rule that labels it `(SDP)`: on `--json`, `--json-pretty`, MCP `get_message` and `get_dialog`, the vCon trace.
  - Limit: `sdp` holds only a whole `application/sdp` body, so a `multipart/*` body with an SDP part has `has_sdp: true` and no `sdp`.
- **`--relay-holdings` asks the relay which calls it holds right now.**
  - Effect: it prints the Call-IDs and exits before any capture opens; under `--json` it prints the body `GET /v1/relay/holdings` returns.
  - Limit: it asks the `--rtpengine-control` relay for at most 32 Call-IDs, or `--relay-holdings-max <CALLS>`, and says when the relay may hold more.
  - Limit: asking transmits, so it needs a live source (`-d` or `-L`) and exits 2 on a file.
  - Limit: a relay that does not answer, declines or sends a reply sipnab cannot trust exits 1 and is never reported as holding no calls.
  - Docs: [Ask the relay which calls it holds](docs/cli-reference.md#ask-the-relay-which-calls-it-holds).

### Fixed

- **A flag whose feature the build lacks is refused on stderr, before the capture opens.**
  - Was: the "requires the 'X' feature" refusals were log lines, so with `SIPNAB_LOG=off` a run exited 2 and printed nothing.
  - Was: `--mcp-transport http` without `mcp-http`, the TLS and API flags and `--hep-send`/`--hep-parse` were refused after the capture had opened.
  - Docs: [Error messages](docs/errors.md) lists the twelve refusals it did not list.
- **The SDP part of a `multipart/*` body links the call's RTP.**
  - Was: sipnab read SDP only from a whole `application/sdp` body, so a SIP-I call whose offer and answer were both multipart had no RTP stream.
  - Effect: the first `application/sdp` part that parses is the message's SDP, beside an ISUP part ([RFC 3204 section 4.1](https://www.rfc-editor.org/rfc/rfc3204.html#section-4.1)) or SIPREC metadata ([RFC 7866 section 9.1](https://www.rfc-editor.org/rfc/rfc7866.html#section-9.1)).
- **A binary part no longer hides the rest of a multipart body.**
  - Was: the multipart reader refused any body that was not UTF-8, and ISUP is binary ([RFC 3204 section 3.1](https://www.rfc-editor.org/rfc/rfc3204.html#section-3.1)).
  - Was: a SIP-I message was not labeled `(SDP)`, and a SIPREC body with a binary part lost its metadata and its stream labels.
  - Effect: the reader splits the bytes and ignores the preamble and the epilogue, as [RFC 2046 section 5.1.1](https://www.rfc-editor.org/rfc/rfc2046.html#section-5.1.1) says.
- **SIPREC metadata is read whatever the case of its media types.**
  - Was: a `Multipart/Mixed` body or an `Application/RS-Metadata+XML` part lost the participants and the stream map, and the TUI ladder dropped its SIPREC lines.
  - Effect: media types are read as case-insensitive ([RFC 2045 section 5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1)).
  - Limit: a `Content-Type` that names `multipart/mixed` only inside a parameter is no longer read as a recording.
- **A relay reply that arrives and cannot be decoded is reported `suspect`, not `unreachable`.**
  - Was: `--relay-stats`, `--relay-holdings`, the TUI relay view and the `/v1/relay/*` routes said "asked, nothing came back" about a reply sipnab held.
  - Effect: MCP `query_relay`, `relay_stats` and `relay_compare` answer such a reply as a success with `outcome: "suspect"` and a `detail` naming the reason.
  - Effect: a relay that sent nothing back is an `internal_error` on those tools.
  - Docs: [`query_relay`](docs/mcp-tools-relay.md#query_relay).
- **The MCP `find_correlated` tool refuses a Call-ID the capture does not hold.**
  - Was: it answered with no legs, while `GET /v1/dialogs/{call_id}/correlated` answered 404 and `--correlate` exited 1.
  - Effect: it fails with `invalid_params` and `data.reason: "not_found"`, as the other Call-ID tools do.
- **The documented examples of the `(SDP)` label are output from real runs.**
  - Effect: `output-formats.md` names the third case that marks a message `(SDP)`: no `Content-Type`, and a body that starts `v=`.

### Security

- **The vCon uuid hash no longer uses the `block-buffer` 0.10 line flagged by GHSA-qwgh-2vcv-g2f7.**
  - Effect: SHA-1 over the `uuid_domain` name comes from `sha1` 0.11.
  - Limit: `block-buffer` 0.10.4 stays only under `rsa` 0.9, for JWE `RSA-OAEP`; `osv-scanner.toml` records why the advisory does not apply there.

## [0.5.230] - 2026-10-25

### Added

- **`--timeline[=<SECONDS>]` prints the call volume over time.**
  - Effect: it prints how many dialogs opened in each interval of that many seconds (60 when given bare), oldest first, with empty intervals kept.
  - Effect: under `--json` it prints one JSON object in the shape `GET /v1/timeline` returns.
  - Limit: `--timeline=0` exits 2, and a span of more than 100,000 intervals exits 1 naming a width that fits.
  - Docs: [Call volume over time](docs/cli-reference.md#call-volume-over-time).
- **`--count-by <DIMENSION>` counts the dialogs by one dimension.**
  - Effect: the dimensions are state, response code, method, a user part, the User-Agent, an address or the codec, largest first.
  - Do: keep the first N values with `--top <N>` (50 by default); the rest are summed on one line.
  - Effect: under `--json` it prints the answer `GET /v1/aggregate` returns.
  - Limit: an unknown dimension, `--top 0`, or `--top` without `--count-by` exits 2.
  - Docs: [Dialogs by one dimension](docs/cli-reference.md#dialogs-by-one-dimension).
- **`--rates-by <DIMENSION>` prints carrier metrics for each value of one dimension.**
  - Effect: it prints ASR, NER, ACD, post-dial delay, the tenth-percentile MOS and the retransmit rate, each group with the population behind it.
  - Effect: it takes every `--count-by` dimension plus `to_domain`, `hour` and `next_hop`; under `--json` it prints the answer `GET /v1/dialogs/rates` returns.
  - Limit: a figure the population cannot support prints `-` (a `null` and its reason under `--json`); an unknown dimension exits 2.
  - Docs: [Carrier metrics by one dimension](docs/cli-reference.md#carrier-metrics-by-one-dimension).
- **`--talkers <BY>` ranks the busiest participants.**
  - Effect: it ranks by sending address (`ip`), `User-Agent` or `Server` banner (`ua`), or the dialed number's leading digits (`prefix`).
  - Do: set the digits with `--prefix-digits <N>` (four by default); under `--json` it prints the answer `GET /v1/talkers` returns.
  - Limit: an unknown dimension, `--prefix-digits 0`, or `--prefix-digits` without `--talkers` exits 2.
  - Docs: [The busiest talkers](docs/cli-reference.md#the-busiest-talkers).

### Changed

- **Every surface that labels a SIP message marks one that carries SDP with ` (SDP)`.**
  - Effect: `INVITE (SDP)` and `200 OK (SDP)` appear on the `-N` lines, the TUI detail title, `--call-report`, the diagnosis summaries, the Mermaid ladder and `analyze_vcon`.
  - Effect: a response with no reason phrase is its code alone, and a message whose method or status code was not parsed reads `request` or `response`.
- **`--cores` accepts `--json` beside a query flag.**
  - Was: the parallel reader writes no per-message lines, so it refused `--json`.
  - Effect: a query flag's answer is printed under `--cores`, and `--json` formats it.

### Fixed

- **The MCP `group_dialogs` tool computes every metric when `metrics` is an empty list.**
  - Was: it computed none and answered groups with empty `metrics` maps, while `GET /v1/dialogs/rates` treats an empty `metrics=` as every metric.
  - Effect: the OpenAPI description of `metrics` no longer says the names are always sorted; they are sorted only when the caller names them.
- **`--multi-device` with `-I` is refused before the run starts.**
  - Was: it was refused, exit 2, after the run had taken the relay snapshot and printed `--relay-stats` when a relay was configured.
  - Effect: the refusal, still exit 2, names both flags and what to drop.
- **An SDP body declared as `Application/SDP`, or with any other case, is read as SDP.**
  - Was: sipnab matched `application/sdp` exactly, so such a message's RTP streams were not linked to the call and the JSON `sdp` field was left out.
  - Effect: media types are read as case-insensitive ([RFC 2045 section 5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1)), by one rule everywhere.
- **The TUI call flow labels a message `(SDP)` by the same rule.**
  - Effect: a `multipart/*` body with an `application/sdp` part (SIPREC, SIP-I) is labeled `(SDP)`.
  - Effect: a body declared as another type is no longer labeled `(SDP)` because its text starts `v=`.
- **The call-volume histogram no longer builds every interval of an unbounded span.**
  - Was: a two-packet capture with one call at the epoch and one in 2023 made sipnab build and serialize 28 million one-minute rows.
  - Effect: a span of more than 100,000 intervals is refused: `422` on REST, `limit_exceeded` on `bucket_seconds` from the MCP `timeline` tool, one line in the TUI.

## [0.5.229] - 2026-10-24

### Security

- **A parser that panics on one input no longer ends the run.**
  - Was: release builds unwind on a panic since 0.5.228, but a panic while reading one hostile input still ended the process.
  - Effect: a panic in the frame decoder, the pcap and pcapng record reader, an archive member or a `-I` vCon container ends only that input.
  - Effect: a HEP packet whose parser panics is refused as `malformed` in `sipnab_hep_datagrams_refused_total`, and the listener goes on.
  - Effect: a panic drops that SIP message or skips that RTP frame; sipnab logs `contained a panic at <location>`.
  - Docs: [A parser that panics](docs/fault-model.md#a-parser-that-panics).
- **`p256` advanced to 0.14, which takes `crypto-bigint` past RUSTSEC-2026-0387.**
  - Was: `crypto-bigint` 0.5.5 could branch on secret values; the `vcon` feature reached it to decrypt an `ECDH-ES` container with a P-256 private key.
  - Effect: `p256` 0.14 resolves `crypto-bigint` 0.7.6, which is fixed ([RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387), published on 2026-10-23).
  - Limit: builds without the `vcon` feature, including the static musl builds, never contained it.
- **The TypeScript client's npm dependencies advanced past advisories.**
  - Effect: `zod` 4.6.7, past [GHSA-mrhx-c7xc-m3w5](https://osv.dev/vulnerability/GHSA-mrhx-c7xc-m3w5) (CVE-2023-54404): zod could exhaust memory validating an oversized constrained collection.
  - Effect: `fast-uri` 3.1.9, past [GHSA-xhq7-xmqj-769h](https://osv.dev/vulnerability/GHSA-xhq7-xmqj-769h), [GHSA-wjr9-j795-jxcr](https://osv.dev/vulnerability/GHSA-wjr9-j795-jxcr), [GHSA-w74x-v6f9-j3xg](https://osv.dev/vulnerability/GHSA-w74x-v6f9-j3xg) and [GHSA-333x-w4r6-6crp](https://osv.dev/vulnerability/GHSA-333x-w4r6-6crp).
  - Effect: `body-parser` 2.4.0, with the `qs` 6.16.1 it requires, past [GHSA-27r3-jxmh-p828](https://osv.dev/vulnerability/GHSA-27r3-jxmh-p828) (CVE-2026-111181).

## [0.5.228] - 2026-10-23

### Changed

- **Release builds unwind on a panic instead of aborting.**
  - Effect: a panic inside a parser of untrusted input can be caught and the run go on; elsewhere it still ends the process per `[crash]`.
  - Limit: the published x86_64-musl binary grows by 2,969,664 bytes (15.1%), to 22,685,568.
  - Limit: on a 516 MB capture the median run went from 2.05 s to 2.11 s.
- **The published binary size ceiling is 23 MB, up from 20 MB.**
  - Effect: the homepage, [Install](docs/install.md) and the build page state 23 MB.

### Security

- **A ban belongs to the token that placed it; scope `admin` lifts any ban.**
  - Was: any token with the `actions` scope could lift a ban another token placed, through `POST /v1/tfps/unban`, `POST /v1/actions/revert`, `tfps_unban` or `actions_revert`.
  - Effect: another token is refused, with REST `403` and MCP `refusal` `not_yours`, and the message names the owner.
  - Do: mint a token with `--token-scope admin` to lift a ban another caller placed.
  - Limit: without `admin`, revert-all backs out only the caller's own bans; `--revert-actions` still lifts every ban sipnab placed.
  - Docs: [Scope: what a token may reach](docs/auth.md#scope-what-a-token-may-reach).
- **MCP writers create their output only if the name is free, never through a link.**
  - Was: `export_capture`, `export_audio`, `build_evidence_package`, `generate_repro` and `shutdown_server`'s `save_to` could overwrite a file or write through a link placed at the name.
  - Effect: each opens with one exclusive create that refuses an existing file and a link.
  - Limit: the command line and the TUI still replace the file the operator named.
  - Docs: [File tools — the shared rule](docs/mcp-tools.md#file-tools--the-shared-rule).
- **MCP `list_captures` and `find_in_captures` skip a symbolic link in `--mcp-file-root`.**
  - Was: a link in the root to a capture outside it was listed, opened for its first packet time, and read by the sweep.
  - Effect: both list regular files only, judged without following a link.
  - Docs: [`list_captures`](docs/mcp-tools-captures.md#list_captures).
- **MCP file tools and the REST compare route refuse a name with a control character.**
  - Was: a name with a newline or a NUL byte passed `--mcp-file-root` and `--api-file-root` and named a file inside the root.
  - Effect: MCP refuses it with `path_refused` and REST with a `400`; a space in a name is still accepted.
  - Docs: [File tools — the shared rule](docs/mcp-tools.md#file-tools--the-shared-rule).
- **MCP `start_tls_capture` accepts only libraries that `list_tls_libraries` reports.**
  - Was: `libraries` took any path, and a root server with `--mcp-allow-tls-capture` wrote a probe for it into the host-wide `uprobe_events` file.
  - Was: a path with a newline in it wrote a second command there.
  - Effect: each name must equal a `path` or `probe_path` from `list_tls_libraries`, and the server never opens a path a client names.
  - Limit: a library path with whitespace or a control character is refused in `libraries`, in `--uprobe-library` and at the write itself.
  - Docs: [`start_tls_capture`](docs/mcp-tools-tls.md#start_tls_capture).
- **Dependencies advanced past advisories published on 2026-10-22 and 2026-10-23.**
  - Effect: `rustls-webpki` 0.103.16 rejects certificate paths through distrusted emSign intermediates ([RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382), CVE-2026-111943).
  - Effect: `webpki-root-certs` 1.0.10 drops the emSign roots ([RUSTSEC-2026-0383](https://rustsec.org/advisories/RUSTSEC-2026-0383)); `ctutils` 0.4.5 closes [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385).
  - Effect: the Python client pins `opentelemetry-api` 1.45.1 ([GHSA-xcq7-p3pf-p88h](https://osv.dev/vulnerability/GHSA-xcq7-p3pf-p88h)) and `certifi` 2026.10.19 ([PYSEC-2026-4320](https://osv.dev/vulnerability/PYSEC-2026-4320)).
  - Effect: the TypeScript client resolves `ip-address` 10.7.4 ([GHSA-rxp7-6hxx-x8q5](https://osv.dev/vulnerability/GHSA-rxp7-6hxx-x8q5)) and `hono` 4.13.13 ([GHSA-5r4p-p66f-jhc7](https://osv.dev/vulnerability/GHSA-5r4p-p66f-jhc7)).

## [0.5.227] - 2026-10-19

### Added

- **`--kill-scanner-detect-only` detects SIP scanners and never answers them.**
  - Effect: sipnab starts no scanner-kill worker and transmits nothing, on a live capture too; it wins over `--kill-scanner`.
  - Do: set `[security] kill_scanner_detect_only` in the config; `--no-kill-scanner-detect-only` turns it off for one run.
  - Effect: `security_findings` (MCP and `GET /v1/security/findings`) carries a new `scanner_response` field: `off`, `detect_only`, `not_answering` or `answering`.
  - Limit: `-K`/`--kill-target` together with detect-only is refused with exit 2.
  - Docs: [Detect scanners without answering them](docs/examples.md#detect-scanners-without-answering-them).

### Fixed

- **The rtpengine reconciler's log lines name the relay once.**
  - Was: the closing line began `rtpengine at rtpengine at 127.0.0.1:22222:`, as did the line for a relay that could not be asked.
  - Effect: they begin `rtpengine at 127.0.0.1:22222:`, as `docs/rtpengine.md` shows.
- **The REST refusal of a remote `Sipnab-Archive-Password` says how the password traveled.**
  - Was: with `--api-tls-cert` the 403 said the password "crossed the network in the clear".
  - Effect: over TLS it says the password was encrypted on the way, and that `--api-accept-archive-passwords` accepts it from other hosts.
  - Effect: over plain HTTP the refusal also names `--api-tls-cert` and `--api-tls-key`.
  - Limit: a password from another host still needs `--api-accept-archive-passwords`, with or without TLS.
- **The documentation quotes what sipnab prints in full.**
  - Was: 438 lines of the user-facing text held an ellipsis, most of them cutting short a quoted error, log line, refusal or command output.
  - Effect: each quote carries the exact text sipnab prints, or the complete output of a run.
  - Effect: the `--help` text of `--show-empty`, `--vcon-digest`, `--api-allow-relay-query` and `--token-scope` names its routes and commands in full.

### Security

- **`zerocopy` and `zerocopy-derive` 0.8.63 replace 0.8.48.**
  - Was: before 0.8.58, `zerocopy-derive` could emit an unsound `FromBytes` or `FromZeros` for a raw-identifier attribute such as `#[r#repr(C)]`.
  - Limit: sipnab writes no such attribute and reaches these crates only through its dependencies; no RustSec or GitHub advisory lists the issue yet.
- **A URL refused for carrying credentials is quoted without them.**
  - Was: three messages quoted the URL a second time in full: a signed vCon's `x5u` URL, a SCITT `Location`, and the G.729 package URL.
  - Effect: each quotes the URL with its user name and password replaced by `[redacted]`, including a password holding an unescaped `?`.

## [0.5.226] - 2026-10-18

### Added

- **`--hep-send` rides out a collector outage without slowing or losing the capture.**
  - Effect: while the collector is unreachable, packets queue up to `--hep-send-queue` MiB (default 64), dropping the oldest at the bound, and replay in capture order.
  - Effect: the sender redials with backoff from 0.1 s to 5 s; `--hep-send-timeout` (default 3 s) bounds every dial and stalled write.
  - Limit: delivery is at-least-once across a reconnect; a stop discards the queue and counts it; over UDP nothing is held or replayed.
  - Limit: a collector that refuses the first connection at startup still stops the run with exit 2.
  - Docs: [When the `--hep-send` collector goes away](docs/cli-reference.md#when-the---hep-send-collector-goes-away).
- **The export counters say what was lost.**
  - Effect: the end-of-run line, `runtime_stats`, `GET /v1/runtime` and Prometheus add `queued`, `replayed`, `dropped` by reason (`queue_full`, `stopped`, `unsent_at_exit`) and the queue depth.
  - Effect: Prometheus gains `reconnects`; a `failure` counts a failed attempt, whose packet stays queued, and losses are the `dropped` count.

### Changed

- **Breaking: `-N -I <file> --cores N` with no whole-capture view exits 2 before reading.**
  - Was: with N above 1 it read the whole capture, printed nothing to stdout and exited 0.
  - Do: add `--report` (or another view), or drop `--cores`; a `[[vcon.rule]]` in the config counts as a view.
- **`--cores` workers contend less over shared counters.**
  - Effect: measured on an idle host against 0.5.225: 3.24M against 3.17M packets per second (median), and 2.8% less CPU time.
  - Limit: `--report` and `--json-dialogs` are byte-identical to 0.5.225 at `--cores 1` and `--cores 4` on the benchmark corpus and two sample captures.

### Fixed

- **A hostile 7z archive no longer ends the run.**
  - Was: a 7z header that declares blocks and no file information made the 7z reader panic, and one such archive given to `-I` stopped sipnab.
  - Effect: sipnab checks the table before decoding and refuses the archive, as it refuses any unreadable one.
- **`--hep-send` sends RTCP in the form Homer keeps.**
  - Was: each RTCP report went as the raw binary datagram with no correlation ID, so none of sipnab's RTCP reached Homer's QoS view.
  - Effect: each report goes decoded to heplify's JSON, with the call's Call-ID in the HEP correlation-ID chunk (`0x0011`).
  - Limit: RTCP whose call sipnab never saw the SDP of is no longer sent; the first such report says so once in the log.
  - Limit: a capture of the media ports alone forwards no RTCP; SIP is unchanged, and RTP is still never forwarded.
- **The Homer guides' test calls carry real audio, and say what reaches Homer.**
  - Effect: the test calls use SIPp's `uac_pcap` and an echoing callee in place of `uac`, which sent no audio.
  - Effect: the guide says that with `hep_id` without `transport=udp` OpenSIPS sends nothing and logs that `hep_tcp` is not initialized.
  - Docs: [Add Homer to your voice stack](https://sipnab.com/docs/homer/), [Connect sipnab to Homer](https://sipnab.com/docs/homer-sipnab/).

## [0.5.225] - 2026-10-17

### Fixed

- **A run refused after its capture opened never prints "stopped early".**
  - Effect: every such refusal is covered: an existing `--redact-map`, `[action_limits]` values, an `--evidence-out` path that cannot be opened.
- **`-D` refuses every config file a run refuses from the file alone.**
  - Effect: that now includes `[actions] tfps`, `[action_limits]`, `[security] alert` and `[filter] expression`, with the run's message and exit status.
- **`[action_limits]` refusals name their key and exit 1.**
  - Effect: they are checked before the capture opens.
- **A refused `[vcon_forward] scitt_url` exits 1 when it comes from the config file.**
  - Effect: every other config-file URL refusal already exits 1; `--vcon-forward-scitt-url` still exits 2.
- **URL refusals name the setting of the surface that reads the URL.**
  - Effect: `--vcon-fetch-url` refusals point at the fetcher's credential setting, not the forwarder's.
- **`--mcp` refuses every flag that writes to stdout.**
  - Was: `--lint`, `--vcon-digest` and `--evidence-out -` wrote lines into the JSON-RPC stream.
- **`--stir-shaken` with `--cores` is refused.**
  - Effect: it exits 2, like the other detection flags the parallel reader does not run.
- **`--uprobe-list` lists the libraries `--uprobe-library` names.**
  - Was: it ignored them.
- **`--tls-lockon-window 0` is refused.**
  - Was: it was accepted silently.
  - Effect: the refusal names the flag.
- **`sipnab g729 status` checks the config file as a run does.**
  - Effect: it refuses an empty `[g729] tables` by name and warns on unknown keys.
- **MCP instructions, refusals and descriptions match the server.**
  - Effect: the `initialize` instructions name every registered action tool, `actions_revert` included.
  - Effect: refusals carry the documented `data.reason`: `invalid_choice`, `missing_param` and `conflicting_params`, and the parameter actually at fault.
  - Effect: `capture_status` stops counting `load.elapsed_sec` once `load.done` is true.
  - Effect: the `hep_senders` description states its real `limit: 0` behavior and how its answer relates to `GET /v1/hep/senders`.
  - Was: a `get_dialog` refusal, a HEP v3 parse error and a seccomp status line printed runs of spaces.
- **Documentation: 29 statements that disagreed with measured behavior are corrected.**
  - Effect: among them are the REST status-code table, the signer-fingerprint examples, `[security] alert` and `[pbx] side` rows, and defaults shown in `--help`.

### Security

- **`zip` 9.0.4 replaces 8.6.0 in sipnab and `sipnab-g729`.**
  - Effect: it clears RUSTSEC-2026-0367, RUSTSEC-2026-0368 and RUSTSEC-2026-0369.
  - Limit: all three concern `zip`'s `extract()` functions, which sipnab does not call: it reads archive members into memory by name.

## [0.5.224] - 2026-10-16

### Fixed

- **Every MCP and REST answer about the loaded capture names it in `capture_identity`.**
  - Was: 19 MCP tools and 18 REST routes that read the capture carried no identity, among them `get_dialog`, `security_findings`, `GET /v1/dialogs` and `GET /v1/report`.
  - Limit: the exceptions are `capture_health`, whose answer carries no strings by design, and `hep_senders`, which reports the HEP listener.
- **`--tag` labels appear on every dialog surface.**
  - Was: they reached `--json-dialogs` and `GET /v1/dialogs/{call_id}` but not the `GET /v1/dialogs` list rows or MCP `list_dialogs` and `get_dialog`.
- **MCP answers arguments that do not match a tool's input schema with `invalid_params` (-32602).**
  - Was: a wrong JSON type or a missing required argument returned a tool result marked `isError`.
  - Effect: the error carries `data.reason` `"invalid_arguments"` and keeps the message that names the field.
- **`sipnab-g729` 0.1.2: the crates.io description names the G.729.1 core layer.**
  - Effect: 0.1.1 added the core layer; the description now says so.
- **A run refused at startup prints no reading summary.**
  - Was: a refusal after the capture opened was followed by "Read 0 packets: 0 of 1 file(s) read in full, 1 stopped early".

## [0.5.223] - 2026-10-16

### Added

- **G.729.1 streams decode to 8 kHz audio: their core layer, decoded as G.729.**
  - Effect: a stream whose SDP binds `G7291/16000` ([RFC 4749](https://www.rfc-editor.org/rfc/rfc4749.html)) is named `G7291` and is decoded wherever G.729 is.
  - Do: install the same tables with `sipnab g729 install`; without them the stream is left out with the same sentence and command.
  - Limit: only the 8 kbit/s core layer of each 20 ms frame is decoded; the layers above it are not, at any bit rate.
  - Effect: a SID ([RFC 5459](https://www.rfc-editor.org/rfc/rfc5459.html)) drives the Annex B comfort noise; exports name the bit rates of the frames decoded as `decoded_as`.

### Fixed

- **An offline `--cores` run started as root drops privileges, as the single-core read does.**
  - Was: the parallel reader opened its files from reader threads and never dropped root.
  - Effect: a root run opens every input file first and drops to `--user` (or `nobody`), so `--user` and `[privilege] user` work with `--cores`.
  - Limit: a set larger than the open-file limit allows exits 2 and says to raise `ulimit -n`.
- **`--cores N` lists calls and RTP streams in capture order, as `--cores 1` does.**
  - Was: `--report`, `--json-dialogs`, `--analyze` and `--lint` findings followed the order the workers were joined, which differed by core count.
  - Effect: rows are sorted by the file's place in the `-I` set, then the first frame's position in that file.
- **`--cores N` refuses the flags its parallel reader does not carry out.**
  - Was: an offline `--cores N` run ran no detectors, decrypted nothing, served no REST or MCP, forwarded no HEP and exited 0 without a word.
  - Effect: each such flag, and `[privilege] chroot` or `user` in the config file, exits 2 and is named.
  - Limit: the whole-capture views (`--report`, `--json-dialogs`, `--analyze`, `--call-report`) run as before.
- **A reader that closes stdout no longer crashes sipnab.**
  - Was: a run piped into `head` panicked with "failed printing to stdout: Broken pipe", exited 101 and wrote a crash report.
  - Effect: end-of-run answers stop writing quietly when the reader has gone, and exit 1 with a message on any other write error.
- **`--mcp` refuses every flag that writes its answer to stdout, and those flags need `-N`.**
  - Was: `--mcp --json-dialogs` and `--mcp --recommend-block` wrote their output into the JSON-RPC stream; `--fail2ban` and `--group-by` could too.
  - Was: `--wireshark` and `--tshark-filter` without `-N` started the TUI and never printed their answer.
  - Effect: they are refused with the `-N` hint, like the other output flags.
- **`--lint-fail-on` refuses a level it does not know.**
  - Was: a level such as `critical` or a misspelling was accepted and turned the gate off.
  - Effect: it exits 2 and names `info`, `notice`, `warning` (or `warn`) and `error`.
- **A filter refuses `<`, `<=`, `>` and `>=` against a true/false field.**
  - Was: `one_way > true` parsed and matched nothing.
  - Effect: it fails to parse with "the field compares with == or !=".
- **`--one-way-delay` and `[media] one_way_delay_ms` apply on every surface, not only the TUI.**
  - Was: the reports, `--json-dialogs`, the filter language, REST, MCP, Prometheus and the vCon analysis scored MOS on the capture alone.
  - Effect: on a G.711 capture, `--json-dialogs` and `GET /v1/streams` move from about 4.4 at 5 ms to 1.0 at 500 ms.
- **`-D` refuses a config file a run would refuse.**
  - Was: a malformed `[pbx] addresses`, `[capture] portrange`, `[mcp] tools`, `[filters]` entry or `[[vcon.rule]] when` passed `-D` with exit 0.
  - Effect: `-D` prints the run's message and exits 1.
  - Effect: without `-N`, `-D` also shows the warnings about config keys it does not know.
- **With `--export-vcon-dir`, an existing `--redact-map` is refused before anything is written.**
  - Was: the run wrote every container and then refused the map, leaving pseudonyms nothing could reverse.
  - Effect: it exits 1 at startup and writes nothing.
- **The vCon caveat no longer says "nothing here is signed".**
  - Was: that was false inside a container a `sign_only` or encrypting rule signs.
  - Effect: it says the parties are what the From and To headers said.
- **`--help` states the real thresholds and no maintainer notes.**
  - Was: `--slow-setup` said 3 s and `--short-calls` 5 s; the defaults are 11 s and 3 s.
  - Was: `--help` said there is no interval flag for relay statistics; `--relay-stats-interval` exists.
  - Effect: twenty flags no longer print rustdoc paths, and no help text prints internal work-item numbers.
- **MCP tools answer `limit: 0`, an unarmed detector and a public bind as documented.**
  - Was: `reconcile_orphans` returned one row for `limit: 0`; it now reads it as the default page.
  - Effect: `generate_fail2ban_rule` says no detector is armed when none is.
  - Effect: the MCP public-bind refusal names its remedies: bind `127.0.0.1`, or supply a token or signing key.
- **Wording and documentation that had drifted from the program are corrected.**
  - Effect: the `sipnab_messages_total` HELP line says its label is the method that opened the dialog; the filter field count is 42.
  - Effect: the REST token scopes list `actions` and `audio`; a `full` token cannot ban a source or open live audio.
  - Effect: seven MCP tools reach the network, `fetch_vcon` included; the `asr` unit in `evaluate_expectations` is a percent.
  - Effect: `max_gunzip_bytes` does bound a gzipped `-I` file, and sipnab receives HEP version 1.
  - Limit: each documentation claim was checked against 0.5.222.

## [0.5.222] - 2026-10-15

### Added

- **G.729 audio decodes, once each host installs the codebook tables with `sipnab g729 install`.**
  - Effect: G.729 Annex A streams, with Annex B comfort noise, decode into WAV exports, vCon recordings, the live audio route and the dead-air and clipping measurement.
  - Do: run `sipnab g729 install` (`--yes` for scripts, `--from` for an offline install); name the table file with `--g729-tables PATH` or `[g729] tables`.
  - Limit: without the tables the stream is left out with `G.729 not decoded: codebook tables not installed; run sipnab g729 install`; the run still exits 0.
  - Limit: sipnab ships no ITU-T table values; only the TUI offers the download, and `[g729] auto_install = true` lets it download without asking.
  - Docs: [G.729 decoding](docs/g729.md); `sipnab g729 status` prints whether the tables are installed, where, and their values hash.

## [0.5.221] - 2026-10-15

### Added

- **MCP `fetch_vcon` and `GET /v1/vcon/fetch/{uuid}` return one vCon from the operator's store by uuid.**
  - Do: turn each on with `--mcp-allow-vcon-fetch` or `--api-allow-vcon-fetch` and set `[vcon_fetch] url`; without them the tool and the route refuse.
  - Effect: the answer carries `stored_form`, `decrypted`, `signature_verified`, `signer_sha256`, `schema_findings` and `container`; the tool is in the `vcon` bundle.
  - Effect: `server_capabilities` reports `runtime.mcp_allow_vcon_fetch` and `GET /v1/capabilities` reports `runtime.api_allow_vcon_fetch`.
  - Limit: the store, the credential and the decryption key come from the `[vcon_fetch]` keys only; the caller gives a uuid, and sipnab writes no file.
- **`--vcon-fetch` verifies a signed container before it writes it.**
  - Effect: it applies `--vcon-fetch-signer-ca` and `--vcon-fetch-signer-sha256` to a signed container and writes nothing for one that does not verify.
  - Effect: the two signer checks (`[vcon_fetch] signer_ca` and `signer_sha256`) no longer need `--vcon-fetch-decrypt-key`.
  - Limit: an encrypted container fetched with a signer check and no key is refused, naming `--vcon-fetch-decrypt-key`.
- **The vCon forwarder polls a SCITT `202` for its receipt.**
  - Effect: after a `202` with a `Location`, it GETs that `Location` ([draft-ietf-scitt-scrapi-11 section 2.4](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.4)) and keeps a `200`'s receipt in `<name>.scitt`.
  - Effect: a `204`, `202`, `429` or `5xx` is polled again; another `4xx` is recorded as the error; new record fields are `poll_status`, `pending` and `poll_error`.
  - Limit: each poll waits the last `Retry-After` at least, else 125 to 250 milliseconds, doubled after each poll, for at most 16 polls.
  - Limit: polling ends within `--vcon-forward-timeout` and at a stop; the record then says `"pending": true` and keeps the `Location`.
  - Limit: it polls a `Location` only on the scheme, host and port of `--vcon-forward-scitt-url`; any other is recorded in `poll_error` and not fetched.
- **An EC P-256 `--vcon-forward-scitt-sign-key` signs ES256.**
  - Was: in 0.5.219 the protected header said RS256 (`-257`), so the signature did not verify under the algorithm it named.
  - Effect: the protected header carries `alg` `-7` ([RFC 9053 section 2.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1)); an RSA key keeps RS256 (`-257`).
  - Limit: a key whose certificate does not match is refused before anything is sent, with exit `2` from the flags.
- **The vCon of a SIPREC recording session names the participants of the recorded call.**
  - Effect: each `<participant>` of the [RFC 7865](https://www.rfc-editor.org/rfc/rfc7865.html) metadata becomes a party, with `sip` or `tel` and `name` ([RFC 7865 section 6.5.1](https://www.rfc-editor.org/rfc/rfc7865.html#section-6.5.1)).
  - Effect: the session's `From` and `To` stay parties 0 and 1, with `role: "recording-client"` or `role: "recording-server"`.
  - Effect: a `sipnab-siprec-streams` attachment maps each recorded stream to its sending participant ([RFC 7865 section 6.8.1](https://www.rfc-editor.org/rfc/rfc7865.html#section-6.8.1)).
  - Effect: a container with audio lists the participant on each channel, from the m-line's `a=label` ([RFC 7866 section 7.1.1](https://www.rfc-editor.org/rfc/rfc7866.html#section-7.1.1), [RFC 4574 section 4](https://www.rfc-editor.org/rfc/rfc4574.html#section-4)).
  - Limit: metadata that is missing or names no participant leaves the parties as before; `--redact` rewrites the participants' `sip`, `tel` and `name`.
- **`--vcon-audio-fetch` gets back the audio a vCon names by `url`.**
  - Effect: `--vcon-audio-fetch <FILE>` reads the container in any form `-I` reads and writes each recording to `<uuid>-dialog<N>.wav` or `.ogg` in `--vcon-audio-fetch-out`.
  - Effect: each file is fetched over `https://`, or read locally with `--vcon-audio-fetch-local`, checked against its `content_hash`, and decrypted with the container's key.
  - Do: set the trust and the size limit with `--vcon-audio-fetch-ca`, `--vcon-audio-fetch-extra-ca` and `--vcon-audio-fetch-max-size` (default 64 MiB).
  - Limit: a `url` that is not `https://` is refused without connecting; files are written mode 0600 and never replace a file that exists.
  - Limit: it exits 0 with every recording written, 1 for an unopened container or a refused recording, 2 for an unusable key, CA or directory.
- **`[[vcon.rule]] live_rtp = "host:port"` sends each matching call's audio as RTP during the call.**
  - Effect: each leg is one RTP stream ([RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html)) carrying L16 ([RFC 3551 section 4.5.11](https://www.rfc-editor.org/rfc/rfc3551.html#section-4.5.11)) at 16 kHz mono, payload type 96.
  - Effect: JSON control messages `start`, `leg` and `stop` go to the same address and map each sent SSRC to the captured stream.
  - Limit: an address other than loopback is refused, exit code 1, unless the rule sets `live_rtp_allow_remote = true`: RTP has no encryption or authentication.
  - Limit: a leg that is SRTP no key decrypted sends nothing; audio from a capture file goes at up to ten times real time.
  - Docs: [Send a call's audio as RTP](docs/vcon.md#send-a-calls-audio-as-rtp).
- **`[vcon] uuid_domain` writes container uuids in the draft-ietf-vcon-vcon-core-04 form.**
  - Effect: the last 62 bits of each uuid are the high 62 bits of SHA-1 over the host name ([section 4.1.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.1.2)).
  - Effect: the first 48 bits are the call's start in milliseconds, and re-exporting a call writes the same uuid.
  - Limit: a value that is not a host name of two or more labels is refused at startup; without the key, uuids are unchanged.
  - Limit: sipnab does not take the name from `sign_cert`.
- **`--report` reports every stored vCon container the run met, read or skipped, with totals.**
  - Effect: a `vCon containers:` section has one row per container: status, form, schema finding count, calls rebuilt, calls by state, duration, `uuid` and file.
  - Effect: a skipped container's row names the reason (`no_key`, `no_sip_signaling`, `not_json`, `not_a_vcon`, `not_opened`, `unsupported_critical`, `unreadable`).
  - Effect: with `--json` or `--json-pretty`, the rows and totals are one JSON object under the key `sipnab_vcon_containers`.
  - Limit: when every file of `-I` is skipped, the section is printed before the run prints `no readable capture files` and exits 1.
- **MCP tool `vcon_directory_report`, in the `vcon` bundle.**
  - Effect: it answers the same report for a directory of `--mcp-file-root`, with the rows paged by `limit` and `cursor` and cut whole to `max_response_bytes`.
  - Limit: the totals cover the whole directory on every page.

### Changed

- **A filter value no longer needs quotes where sipnab can tell where it ends.**
  - Effect: `method == INVITE`, `method == 'INVITE'` and `method == "INVITE"` are one filter on every surface that takes a filter.
  - Effect: the field decides how a value is read: `to.user == 1001` is the user `1001`, and `src.port == '5060'` is the port 5060.
  - Limit: a numeric field refuses a value that is not a finite number, and a boolean field anything but `true` and `false`.
  - Limit: quotes stay required for whitespace, `'`, `"` or an unmatched `)`, for a leading `=`, `!`, `<`, `>` or `@`, and for an empty value.
  - Docs: [docs/filter-dsl.md](docs/filter-dsl.md#values) lists every case.
- **In a filter, an `@` inside a word is part of the value.**
  - Was: `call_id == a84b4c76@pc33.example.com` was read as a reference to a named filter `pc33`.
  - Effect: a parse error's `position` is the 0-based character column the caret marks; it was a byte offset.
  - Effect: `&&` and `||` are refused with a message naming `AND`, `OR` and `NOT`.

### Fixed

- **A sniffed relay control message no longer reports the HEP listener's trust.**
  - Was: under `--hep-parse`, a sniffed rtpengine mirror was reported as `hmac-verified` or `plain-secret` on a run with `--hep-auth-mode hmac` or `plain`.
  - Effect: `explain_attribution` reports it `port-gated-only`; only a message the `--hep-listen` socket delivered takes the listener's trust.
  - Effect: `decode_ng` reports `port-gated-only` for every frame; `delivery` still says `hep`.
- **A vCon `dtmf_events` rule writes RTP key presses sent from a socket no SDP advertised.**
  - Was: sipnab decoded such keys and wrote no `keydown` or `keyup` for them.
  - Effect: the party whose SDP advertised the destination socket received the event, and the other party of the two sent it.
  - Limit: an event still adds nothing when no single party advertised its destination socket, such as a socket only a forked response named.
- **MCP `list_captures` and `find_in_captures` list and sweep stored vCon containers.**
  - Was: a `*.vcon.json` in `--mcp-file-root` that `open_capture` reads was never offered or searched.
  - Effect: both take `*.vcon.json` and `*.vcon.json.gz`, and each `list_captures` entry carries `kind`: `capture` or `vcon`.
  - Limit: a `.<name>.partial` file the fetcher or the forwarder is still writing is not listed.
- **A lost packet is silence of its own length in exported and live audio.**
  - Was: each lost packet shortened the WAV by its duration, and in a stereo export the two parties drifted apart.
  - Effect: frames are placed by their RTP timestamps ([RFC 3550 section 5.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1)); time with no audio received is silence.
  - Effect: reordered packets play in timestamp order, and a packet that repeats a timestamp plays once and is counted.
  - Limit: the silence is bounded by how long the stream lasted in capture time; a longer timestamp jump is not filled, it is counted and named.
  - Limit: the timestamps cannot tell a lost packet from a sender pausing, and the export summary names both.
- **In a stereo export, a party who starts later starts later in the file.**
  - Was: each channel began at its own first retained sample, so a party who first spoke 2 seconds into the call was heard 2 seconds early.
  - Effect: each channel is preceded by silence for the time between the first channel's start and its own, measured from capture time.
- **Comfort Noise and DTMF event packets are no longer decoded as speech.**
  - Was: `--retain-audio` kept them with the audio: a 4-octet DTMF event became 4 samples of noise and put the audio out of step.
  - Effect: only packets of the stream's own payload type are retained.
- **sipnab waits up to 5 seconds for a `tfps_ctl` that is still open for writing.**
  - Was: `exec` fails with "Text file busy" (`ETXTBSY`) while a process holds the file open for writing, and sipnab gave up after 500 ms.
  - Effect: a `tfps_ctl` that times out no longer loses the stderr it wrote before sipnab stopped it.
  - Limit: a file that is free is spawned at once, as before.
- **`--cores` reads a copied SIP datagram once instead of once per worker.**
  - Effect: on a 535,000-packet capture at `--cores 4`, medians are 3.27 million packets per second against 0.5.220's 3.12 million.
  - Limit: against the code before the 0.5.220 change it is 3.13 million against 3.45 million; the copies still cost about 9% of throughput.
  - Limit: reports are byte-identical to 0.5.220 at `--cores 4` and `--cores 1`.

## [0.5.220] - 2026-10-14

### Fixed

- **Under `--cores`, two calls that reuse one media socket pair and SSRC stay two streams.**
  - Was: when their SIP and RTP ran between different hosts, both calls' packets became one stream, with duration and jitter measured across the gap.
  - Effect: every worker gets a copy of each packet that can carry SDP; SIP, RTP, dialog and undecodable-frame counts are unchanged.
  - Limit: SIP inside a tunnel that the dispatcher does not open (GRE, VXLAN, IP-in-IP) is not copied.
  - Limit: on a 20,000-call capture, `-I --cores 8 --report` took 0.84 to 0.91 seconds against 0.78 to 0.80 before; `--cores 1` is unchanged.

## [0.5.219] - 2026-10-14

### Added

- **`[[vcon.rule]]` keys `campaign_header`, `skill_header` and `interaction_id_header` fill the vCon CC extension's Dialog parameters.**
  - Effect: each names a SIP header whose value becomes `campaign`, `skill` or `interaction_id` on the signaling Dialog Object ([section 3.2 of draft-ietf-vcon-cc-extension-02](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-cc-extension-02#section-3.2)).
  - Limit: sipnab writes the draft's `interaction_id`, which vcon-lib's Dialog list spells `interaction`; `--redact` turns `interaction_id` into a token.
- **A `[[vcon.rule]]` container carries a `tags` attachment.**
  - Effect: its body is a list of `"name:value"` strings, the shape vcon-lib reads.
  - Effect: it names the rule, each `@name` filter of the rule's `when` that the call matched, and up to five findings of the signaling diagnosis.
- **A SIP MESSAGE becomes a vCon `text` Dialog Object.**
  - Effect: each MESSAGE with content is a `text` object ([section 4.3.1.3 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3.1.3)), with the body inline under its `Content-Type`.
  - Limit: typing indications and empty messages are not text, and sipnab does not parse MSRP, so MSRP text has no text dialog.
  - Limit: `--redact` removes the text and keeps its clock and parties.
- **The vCon signaling Dialog Object carries `party_history`.**
  - Effect: it lists the `join`, `drop`, `hold` and `unhold` events the capture shows ([section 4.3.13 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3.13)).
  - Do: set the new `[[vcon.rule]]` key `dtmf_events` to add `keydown` and `keyup` with the digit; it turns telephone-event decoding on for the run.
  - Effect: key events come from INFO `application/dtmf-relay` and [RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html) telephone events.
  - Limit: `--redact` removes the key events.
- **A vCon carries the network's STIR verdict as a `stir-verification-report` attachment.**
  - Effect: sipnab copies the `verstat` parameter (ATIS-1000074) of the initial INVITE into the report of [section 7.3 of draft-howe-vcon-sip-signaling-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-7.3).
  - Effect: `result` is `verified`, `failed` or `no-signature`, with the PASSporT's `attest`, `orig` and `dest` claims beside it.
  - Limit: the report says that sipnab verified nothing and names no verifier; with no `verstat`, there is no report.
- **`[[vcon.rule]] sip_messages` attaches the initial INVITE and its final response in wire format.**
  - Effect: the attachments are `sip-invite` and `sip-response`, with `mediatype: "message/sip"`, and `sip-sdp` for each one's SDP ([section 8.1 of draft-howe-vcon-sip-signaling-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-8.1)).
  - Limit: the bytes lose their credential header lines; the rule's inline budget covers them; `--redact` removes them.
  - Limit: the `-I` reader reads `message/sip` attachments only from a container that has no trace.
- **The vCon `sip-message-trace` body carries the draft's trace format.**
  - Effect: the body and each message gain `direction`, `party`, `status_text` and `body` ([section 6.2.1 of draft-howe-vcon-sip-signaling-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-6.2.1)).
  - Effect: `version` is now the string `"1.0"` and was the number `1`; `schema_version` and every existing message field stay as they were.
  - Limit: `direction` is `"received"` on every message; `party` is absent when the tags match neither party; `--redact` removes each `body`.
- **The vCon signaling Dialog Object carries `sip_cseq`, `parties` and `duration`.**
  - Effect: `sip_cseq` is the CSeq number of the request that created the dialog ([section 5.4 of draft-howe-vcon-sip-signaling-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-sip-signaling-00#section-5.4)).
  - Effect: `parties` is `[0, 1]`, the `From` party then the `To` party ([section 4.3.4 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3.4)).
  - Effect: `duration` is the 200 to the initial INVITE through the BYE, in seconds.
  - Limit: `sip_cseq` and `duration` are absent when the capture lacks those messages; a capture that joined late adds an empty party that `originator` names.
- **Enrichment services may answer with WTF transcriptions.**
  - Effect: a `[[vcon.enrich]]` answer may hold an Analysis Object of type `wtf_transcription` ([section 6.1 of draft-howe-vcon-wtf-extension-02](https://datatracker.ietf.org/doc/html/draft-howe-vcon-wtf-extension-02#section-6.1)).
  - Effect: a container that holds one lists `wtf_transcription` in `extensions`, and not in `critical`.
  - Limit: an answer whose transcription lacks the required `transcript`, `segments` and `metadata` sections is recorded as `malformed`, and none of it is kept.
- **Each enrichment Analysis Object records its provenance.**
  - Effect: it carries a `provenance` record ([section 4 of draft-howe-vcon-provenance-00](https://datatracker.ietf.org/doc/html/draft-howe-vcon-provenance-00#section-4)), and the container lists `provenance` in `extensions`.
  - Effect: `inputs` names each element sent to the service with the SHA-512 of its [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) form; `output_hash` is the SHA-512 of the body.
  - Limit: the `sipnab-enrichment` attachment stays: it also records the services that added nothing.
- **An enrichment service may supply a lawful basis, when you allow it.**
  - Do: set `lawful_basis = true` on a `[[vcon.enrich]]` to let its answer carry `attachments` ([section 5 of draft-howe-vcon-lawful-basis-02](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lawful-basis-02#section-5.1)).
  - Effect: sipnab checks the shape, carries it as sent and lists `lawful_basis` in `extensions`.
  - Limit: sipnab still writes no lawful basis of its own; without the key, an answer with attachments is `malformed`.
- **The vCon forwarder can register SCITT lifecycle statements.**
  - Do: name the transparency service with `--vcon-forward-scitt-url` (or `[vcon_forward] scitt_url`), and sign with `--vcon-forward-scitt-sign-key` and `--vcon-forward-scitt-sign-cert`.
  - Do: name the issuer with `--vcon-forward-scitt-issuer`; `--vcon-forward-scitt-auth-file` and `--vcon-forward-scitt-ca` authenticate and trust the service.
  - Effect: for each container delivered it registers `vcon_created` and `vcon_sent` ([section 5 of draft-howe-vcon-lifecycle-01](https://datatracker.ietf.org/doc/html/draft-howe-vcon-lifecycle-01#section-5)) as COSE_Sign1 statements signed RS256.
  - Effect: what the service answered, receipts included, goes into `<name>.scitt` beside the delivered container.
  - Limit: a statement that does not register is recorded and not retried, and the delivery stands; sipnab registers no `vcon_deleted`.
- **An encrypting `[[vcon.rule]]` writes audio by URL as its own JWE.**
  - Was: sipnab refused `audio = "url"` with `encrypt_to` at startup.
  - Effect: the audio file is encrypted to the same `encrypt_to` certificates and named `<content_hash>.wav.jwe` or `.ogg.jwe`, so it carries no Call-ID.
  - Effect: the recording names the file's URL, the `mediatype` of the audio inside, and the `content_hash` of the file as written, the ciphertext.
- **A `[[vcon.rule]]` can write its recordings as Ogg Opus.**
  - Do: set `audio_format = "opus"` for Opus ([RFC 6716](https://www.rfc-editor.org/rfc/rfc6716.html)) in Ogg ([RFC 7845](https://www.rfc-editor.org/rfc/rfc7845.html)), `mediatype` `audio/ogg`; `"wav"` is the default.
  - Effect: the bitrate is 24 kbit/s per channel, constant; a two-way G.711 call fits the 5 MiB default for 643 seconds, against 122 as WAV.
  - Limit: refused at startup: another `audio_format`, one on a rule whose `audio` is `omit`, and `opus` in a build without the `opus` feature.
  - Limit: `opus` is a new Cargo feature, in `full`; building it needs `cmake` and a C compiler, and the static musl builds do not carry it.
- **A signed vCon can name its certificate chain by URL (`x5u`).**
  - Effect: `sign_cert_url = "https://certs.example.com/signer-chain.pem"` on a `[[vcon.rule]]` writes `x5u` beside the `x5c`.
  - Do: read a signature that has `x5u` and no `x5c` with `--vcon-x5u-ca <FILE|system>` (`[vcon_input] x5u_ca`).
  - Limit: the chain is fetched over HTTPS only, at most 256 KiB, at most 10 seconds, each URL once per run.
  - Limit: without the flag sipnab fetches nothing and refuses such a container; a `sign_cert_url` that is not `https://` is refused at startup.
- **`--vcon-resign` re-signs a signed vCon for a long-term archive.**
  - Do: run `sipnab --vcon-resign <FILE> --vcon-resign-key <KEY> --vcon-resign-cert <CHAIN> --vcon-resign-out <OUT>`.
  - Effect: it verifies every signed layer of the input and writes a new JWS, mode `0600`, with the input byte for byte as its payload.
  - Limit: it refuses an outermost signing certificate outside its validity period, an unsigned input, and an output that exists.
  - Limit: it exits `0` written, `1` refused, `2` for a key, certificate or signer check that does not load.
  - Effect: every reader walks the nesting, up to 16 signed layers; `--vcon-signer-ca` and `--vcon-signer-sha256` apply to the outermost signer.
- **An encrypted vCon can have several recipients, and EC keys.**
  - Effect: `encrypt_to` in `[[vcon.rule]]` and `[vcon]` takes a list of certificates and writes one `recipients` entry each ([RFC 7516 section 7.2.1](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1)).
  - Effect: an EC P-256 recipient gets `ECDH-ES+A256KW` ([RFC 7518 section 4.6](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6), [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html)); an RSA one keeps `RSA-OAEP`.
  - Effect: an EC P-256 `sign_key` signs `ES256`, an RSA one keeps `RS256`, and the readers and the fetcher open and verify both.
  - Limit: an empty list is refused, and so is a signature whose `alg` is not the algorithm of its certificate's key.
- **A `[[vcon.rule]]` can sign without encrypting.**
  - Effect: `sign_only = true` writes a JWS signed with `sign_key` and `sign_cert`, with no encryption; `compress = "gzip"` signs the gzip.
  - Limit: refused at startup: `sign_only` beside the rule's own `encrypt_to`, `sign_only` without a signing key, and `sign_key` without `encrypt_to` or `sign_only`.
  - Limit: the signature attests sipnab's record of what it observed, not who took part in the call.
- **An encrypting `[[vcon.rule]]` can compress what it encrypts.**
  - Do: set `compress = "gzip"` to sign the gzip ([RFC 1952](https://www.rfc-editor.org/rfc/rfc1952.html)) of the vCon; `"none"` is the default.
  - Effect: the encrypted form then names `cty: "application/vcon+gzip"`.
  - Limit: another `compress` value, or `compress` on a rule without `encrypt_to`, is refused at startup.
  - Limit: `--vcon-fetch-decrypt-key` inflates a gzip payload up to `--vcon-fetch-max-size`; a container with a JWE `zip` header is refused.
- **`[vcon]` sets the sealing keys once for every rule.**
  - Effect: `encrypt_to`, `sign_key`, `sign_cert` and `compress` in `[vcon]` are the values of each `[[vcon.rule]]` that does not set its own.
  - Limit: the section's `sign_key`, `sign_cert` and `compress` apply only to rules that encrypt; a rule without an `encrypt_to` still writes the unsigned form.
- **An encrypting rule writes each change to a sealed vCon as a new instance.**
  - Was: a rule with `encrypt_to` rewrote the encrypted file under the same uuid each time a call changed.
  - Do: set the new `[[vcon.rule]]` key `sealed_updates`: `new-uuid` (the default), `same-uuid` or `final-only`.
  - Effect: `new-uuid` writes each later version as a new file whose `amended` object names the uuid before it ([Section 4.1.9 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.1.9)).
  - Effect: `same-uuid` keeps the old behavior with a startup warning; `final-only` writes one encrypted container, when the call ends.
  - Limit: any other value is refused at startup; `[vcon]` does not supply the key, and a rule without `encrypt_to` still rewrites in place.
- **Every vCon reader opens the signed, encrypted and gzip forms.**
  - Effect: `-I`, MCP `analyze_vcon` and `validate_vcon`, `POST /v1/vcon/analyze` and `POST /v1/vcon/validate` inflate gzip up to 64 MiB, decrypt and verify.
  - Do: give the private key with `--vcon-key <FILE>` (`[vcon_input] key`); without it an encrypted container is refused, naming `--vcon-key`.
  - Do: check the signer with `--vcon-signer-ca <FILE|system>` and `--vcon-signer-sha256 <HEX>` (`[vcon_input] signer_ca`, `signer_sha256`); with either set, an unsigned container is refused.
  - Effect: `analyze_vcon` takes `container_base64`; the REST routes take `application/vcon+gzip`, `application/vcon` and `application/vcon+json` beside `application/json`.
  - Effect: the `rebuilt_from_vcon` finding names each layer opened and the signer's SHA-256 fingerprint.
- **`--vcon-fetch` can check who signed a decrypted vCon.**
  - Effect: `--vcon-fetch-signer-ca <FILE>` (`[vcon_fetch] signer_ca`, or `system`) requires the signing certificate to chain to a CA in that file.
  - Effect: `--vcon-fetch-signer-sha256 <HEX>` (`[vcon_fetch] signer_sha256`) requires that SHA-256 fingerprint, plain or colon-separated.
  - Limit: each needs `--vcon-fetch-decrypt-key`; a container whose signer fails the check, or that is not encrypted, is not written.
- **The vCon forwarder names a gzip format container's media type.**
  - Effect: a container that starts with the gzip magic bytes `1f 8b` goes as `Content-Type: application/vcon+gzip`; before, every POST and PUT said `application/json`.
  - Do: set a JSON container's type with `--vcon-forward-content-type <TYPE>` (`[vcon_forward] content_type`): `application/json` (the default), `application/vcon+json` or `application/vcon`.
  - Limit: on 2026-10-14 a self-hosted conserver answered `500` to a gzip format container; do not put one in a spool a conserver reads.
- **The vCon forwarder and fetcher can add a CA to the host's bundle.**
  - Effect: `--vcon-forward-extra-ca` (`[vcon_forward] extra_ca`), `--vcon-fetch-extra-ca` (`[vcon_fetch] extra_ca`) and `--hep-tls-extra-ca` trust a CA file in addition to the host's bundle.
  - Limit: `--vcon-forward-ca` and `--vcon-fetch-ca` still trust only their file; the two forms together are refused.
- **Status line 3 shows the F7 filter as a summary.**
  - Effect: the line names each selection in a few words, such as `F7: 7 methods, From~alice, To~bob · F full`.
  - Do: press `F` to switch between the summary and the full expression; the key is `[keybindings] filter_detail`.
  - Do: set `[display] view_filter_detail = "full"` to start with the full expression.
  - Limit: a filter applied as an expression is always shown in full; a line 3 wider than the terminal ends in `…`.
- **`F6` in the call flow draws each RTP stream as its own arrow.**
  - Effect: each stream is a row at the time of its first packet, with a label like `RTP (PCMA) 250 6000→33912`: codec, packet count, ports.
  - Effect: a stream with no reverse stream is marked `one-way`; a media address no SIP message uses gets its own column.
  - Effect: the extended view (`x`) draws the streams of every leg; `Enter` opens a stream, and the Mermaid export (`E`) includes stream rows.
  - Limit: a call with no captured RTP still shows the SDP-derived bar.
  - Credit: Reported by Ihor Olkhovskyi ([@igorolhovskiy](https://github.com/igorolhovskiy)) in [#495](https://github.com/NormB/sipnab/issues/495), which this closes.

### Fixed

- **SDP in an OPTIONS response no longer links an RTP stream to the OPTIONS dialog.**
  - Was: a call's first 10 RTP packets were bound to the OPTIONS dialog of a phone that had answered OPTIONS with its media socket.
  - Effect: only SDP in an INVITE, ACK, PRACK or UPDATE, or a 1xx or 2xx response to one, links a stream ([RFC 6337 section 2.2](https://www.rfc-editor.org/rfc/rfc6337.html#section-2.2)).
  - Limit: SDP in any other method, or in a 3xx to 6xx response, links none ([RFC 6337 section 2.4](https://www.rfc-editor.org/rfc/rfc6337.html#section-2.4)).
- **The signed and encrypted forms place their headers and name `cty` as core-04 says.**
  - Was: an encrypting rule wrote `cty: "application/vcon+json"`; it now writes `application/vcon`, or `application/vcon+gzip` with `compress = "gzip"`.
  - Effect: the signature carries `x5c` and `uuid` in its unprotected `header`, and `alg` alone is protected.
  - Effect: the encrypted form carries `cty`, `enc` and `uuid` in `unprotected` and `alg` in each recipient's `header`, with no `protected` member.
  - Limit: the reader still accepts the placement that 0.5.217 and 0.5.218 wrote, and the fetcher reads any `cty`.
  - Limit: a header name given two different values in two places, `x5c` included, is refused.
- **vCon `json` bodies are the JSON value, not its text.**
  - Was: sipnab wrote every attachment and analysis body as a string holding the JSON text ([Section 2.3.2 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-2.3.2)).
  - Effect: `jq '.analysis[0].body.capture_completeness'` reads it without `fromjson`.
  - Limit: the `-I` reader still accepts both shapes, and an enrichment service may still answer with a string.
- **sipnab refuses a vCon whose `critical` lists an extension it does not support.**
  - Was: no reader checked `critical` ([Section 4.1.4 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.1.4)); sipnab supports `sip-signaling` and `CC`.
  - Effect: `-I` skips such a container, naming each unsupported extension, and fails when you named the container directly.
  - Effect: `analyze_vcon` and `POST /v1/vcon/analyze` answer `verdict: unreadable`; `validate_vcon` refuses with `invalid_params`, and `POST /v1/vcon/validate` with `422`.
- **A vCon for a call the caller canceled while it rang records `no-answer`.**
  - Was: sipnab wrote `disposition: "failed"` for a CANCEL followed by `487 Request Terminated`.
  - Effect: it writes `no-answer` when the capture holds the CANCEL ([Section 4.3.11 of draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3.11)).
  - Limit: a `487` with no CANCEL in the capture stays `failed`.
- **sipnab decodes telephone events at a dynamic payload type on the audio SSRC.**
  - Was: for a session with `a=rtpmap:96 telephone-event/8000`, sipnab looked for telephone events at PT 101 and decoded none.
  - Effect: the payload type and clock rate come from the `a=rtpmap` of the session that owns the stream, for any dynamic PT.
  - Limit: PT 101 at 8000 Hz remains the default only when no SDP ties the stream to a session that negotiated telephone-event.
- **The vCon page's limits section states what the code does.**
  - Was: it said a container never carries a `url`, and that nothing ties the two legs of a B2BUA call.
  - Effect: it names `audio = "url"`, the `sipnab-related-legs` attachment and `grouping = "call"`.

### Security

- **rustls advanced to 0.23.46 (RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348, RUSTSEC-2026-0349).**
  - Effect: [RUSTSEC-2026-0346](https://rustsec.org/advisories/RUSTSEC-2026-0346): `Debug` output of client session values exposed TLS secrets.
  - Effect: [RUSTSEC-2026-0347](https://rustsec.org/advisories/RUSTSEC-2026-0347): buffered application data could be sent to the outer server after an ECH rejection.
  - Effect: [RUSTSEC-2026-0348](https://rustsec.org/advisories/RUSTSEC-2026-0348): Brotli certificate decompression could allocate up to 1 GiB before authentication.
  - Effect: [RUSTSEC-2026-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349): an unauthenticated ServerHello could downgrade later connections to classical key exchange.
  - Limit: 0.23.46 closes all four; both lockfiles and the release binaries carry it.

## [0.5.218] - 2026-10-14

### Added

- **`--vcon-fetch` decrypts encrypted vCons.**
  - Do: give it `--vcon-fetch-decrypt-key` (or `[vcon_fetch] decrypt_key`); the key file must be readable by its owner only.
  - Effect: an encrypted container is decrypted, its signature is verified against its `x5c` certificate, and it is written as the unsigned vCon.
  - Effect: the log names the SHA-256 fingerprint of the signing certificate.
  - Limit: a key the container was not encrypted to, or a signature that does not verify, writes nothing.
  - Was: without the key the fetcher refused an encrypted container; it now writes it as the store holds it.

### Changed

- **The homepage groups what sipnab supports into six cards.**
  - Was: the "Check what sipnab supports" section was one 16-row table that named no vCon capability.
  - Effect: the cards are capture and inputs, analysis and diagnosis, call records (vCon), security, the terminal UI, and integrations and output.
  - Effect: two rows are corrected: Prometheus metrics include call, MOS and security series, and the gnu no-audio packages carry no WASM plugins.

### Fixed

- **Every homepage link lands on the section that answers it.**
  - Was: several capability cards linked to a page top, or to a section that did not cover the card.
  - Effect: the docs gained SIP over WebSocket and reassembly, the HEP senders, the linter's exit code and plugin availability per release build.
  - Effect: the docs gained a table of the MCP tools that write or act, with the flag that allows each.
- **The uprobe TLS capture card and the README described the wrong build requirement.**
  - Was: they said the capability is not in the static musl builds and needs a kernel with BTF.
  - Effect: `--uprobe-tls` is in every Linux build, and its default tracefs backend needs no BTF.
  - Limit: only the eBPF backend needs BTF and the gnu builds.
- **RFC links keep their section anchor.**
  - Was: `rfc-editor.org/rfc/rfcN` redirects to a metadata page and drops the `#section-` anchor.
  - Effect: every RFC link uses the `.html` page, as in [RFC 3261 section 17.1.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.3).
  - Effect: this covers the docs, the site, lint findings and MCP tool descriptions.

## [0.5.217] - 2026-10-13

### Added

- **Encrypted vCons.**
  - Do: give a `[[vcon.rule]]` `encrypt_to` (a PEM certificate), `sign_key` and `sign_cert` to write each container in encrypted form.
  - Effect: the container is signed with JWS (`RS256`, the chain in `x5c`), then encrypted with JWE (`RSA-OAEP`, `A256CBC-HS512`) to the certificate's key.
  - Effect: the `uuid` travels in the unprotected header, and each file is named `<uuid>.vcon.json` rather than after the Call-ID.
  - Effect: the forwarder reads the uuid of a signed or encrypted container from its header.
  - Limit: refused at startup: missing or mismatched keys, a signing key other users can read, and a rule with `audio = "url"`.
- **Copying from the call flow, and starting with the mouse released.**
  - Was: the TUI captures the mouse for wheel scrolling, so the terminal's own text selection did not work without `F12` or `Shift` while dragging.
  - Effect: `y` in the call flow copies the selected message, and the raw message view's key bar shows `F12 Select`.
  - Do: set `[display] mouse_capture = false` to start the TUI with capture off.
  - Credit: Reported by Ihor Olkhovskyi ([@igorolhovskiy](https://github.com/igorolhovskiy)) in [#484](https://github.com/NormB/sipnab/issues/484), which this closes.

### Changed

- **RTP Streams opened from a call flow lists that call's streams, and `Esc` returns.**
  - Was: `r` in a call flow listed every captured stream, and `Esc` from there went to the Call List, past the flow.
  - Effect: `r` lists the streams sipnab linked to the dialogs the flow shows, and `a` switches between those and every stream.
  - Effect: status line 3 says which streams the list shows and counts the streams linked to no call.
  - Effect: `Esc` returns to the flow and keeps its selected message and scroll.
  - Limit: RTP Streams opened with `Tab` from the Call List is unchanged.
  - Credit: Reported by liwangob ([@WangKLi](https://github.com/WangKLi)) in [#482](https://github.com/NormB/sipnab/issues/482), which this closes.

### Fixed

- **Enter on a call flow's RTP bar no longer opens another call's stream.**
  - Was: with no stream linked to the call, it opened the first stream in the store, which could belong to any call.
  - Effect: it opens the call's streams in RTP Streams, which says why there are none.
- **`-e` narrows the TUI.**
  - Was: the match expression and the header patterns `--from`, `--to`, `--contact` and `--ua` narrowed only the `-N` printout.
  - Effect: the TUI keeps a dialog once one of its messages matches, with every later message of that dialog.
  - Effect: the REST API and MCP server that a TUI run starts read the same dialogs.
  - Credit: Reported by Ihor Olkhovskyi ([@igorolhovskiy](https://github.com/igorolhovskiy)) in [#483](https://github.com/NormB/sipnab/issues/483), which this closes.

## [0.5.216] - 2026-10-13

### Added

- **Named filters: a `[filters]` table, used as `@name` everywhere.**
  - Do: define a filter once in the config file (`sales = "@carrier-a AND to.user =~ '^8'"`).
  - Effect: use it in `--filter`, `--export-vcon-when`, `[filter] expression`, the REST `filter` parameter, an MCP tool's `filter` argument and the TUI filter dialog.
  - Effect: a name can be part of a larger expression and can reference other names; the built-in aliases work the same way (`@problems`).
  - Limit: sipnab refuses to start on a malformed name, a built-in name, an unknown reference, a loop, or an expansion that does not parse.
  - Limit: a filter given at run time that names something undefined is refused, and the refusal lists the names that are defined.
- **Filter fields for calls through a PBX.**
  - Effect: `from.host` and `to.host` are the URI host without its port; `from.uri`, `to.uri` and `ruri` are the URIs as written.
  - Effect: `pai.user` is the P-Asserted-Identity user, and `rtp.codecs` is every codec a call used.
  - Effect: `side` is `inbound`, `outbound` or `internal`, relative to a new `[pbx] addresses` list.
  - Effect: `endpoint` is the name that the run's hosts file, `--names` files and `[names.manual]` give either end.
- **Export rules: `[[vcon.rule]]`.**
  - Effect: each rule pairs a filter (`when`, which takes `@name` filters), a directory (`dir`) and an audio setting (`audio = "inline"` or `"omit"`, the default).
  - Effect: `audio = "url"` writes the audio to a WAV beside the container, named by an HTTPS `audio_url_base` with the WAV's `content_hash`.
  - Effect: a call that matches several rules is written once per rule; each rule has its own `max_inline_media_mib` and its own end-of-run line.
  - Effect: REST `GET /v1/vcon/spool` and MCP `vcon_spool_status` take a `rule` naming the spool to read.
  - Limit: a live capture with a rule refuses `--redact`, `--redact-map` and `--content-deny-tombstone`; a rule with no `dir` or an unknown key is refused.
- **A vCon names the call's other legs; a rule can write one container per call.**
  - Effect: a leg of a call through a PBX or a B2BUA carries a `sipnab-related-legs` attachment listing each other leg's container uuid, strategy and score.
  - Effect: every export adds it: rules, `--export-vcon-when`, `--export-vcon`, REST `/v1/dialogs/{call_id}/vcon` and MCP `export_vcon`.
  - Do: set `grouping = "call"` on a `[[vcon.rule]]` for one container per call, with a `sipnab-call-legs` attachment that states each tie.
  - Limit: `leg`, one container per dialog, stays the default, because a timing tie can be wrong.
- **Enrichment before a container is written: `[[vcon.enrich]]`.**
  - Do: name a service of your own, a URL or a program, and the rules whose calls go to it.
  - Effect: sipnab sends each leg's audio and the container, and appends the Analysis Objects the service answers with to the container's `analysis`.
  - Effect: services run in order; a `sipnab-enrichment` attachment records every service a call was sent to, what was sent and how it ended.
  - Limit: on a live capture, calls wait in a queue of at most 64; a call that finds the queue full is written at once.
  - Limit: `http://` is accepted only to a loopback address, and a run with `--redact` and an enrichment is refused.
- **A call's audio while it is in progress, over a WebSocket.**
  - Do: set `live_audio = true` on a `[[vcon.rule]]`, and mint a token with the new `audio` scope (`--token-scope audio`).
  - Effect: `GET /v1/calls/live` lists the calls in progress, and `GET /v1/calls/live/events` announces each as a server-sent event.
  - Effect: `GET /v1/calls/{call_id}/audio` is a WebSocket that sends the call's audio as 16-bit PCM, one message per RTP packet.
  - Limit: off a loopback address, a `live_audio` rule refuses to start without API TLS and a signing key.
  - Limit: no other scope satisfies `audio`, and a call that `--content-deny-header` withholds is not served.
- **A vCon written as the call starts and rewritten as it changes.**
  - Do: set `live = true` on a `[[vcon.rule]]`; it works on a live capture, and with `-I` the key has no effect.
  - Effect: each matching call's container is written as soon as the call starts and rewritten in place, under the same `uuid`.
  - Effect: each write carries `updated_at`, and `created_at` stays the time of the first write.
  - Limit: audio and enrichment come with the write after the call ends.
- **G.722 audio is decoded.**
  - Effect: a stream carrying G.722 (static payload type 9) is retained and written to a WAV or a vCon as 16 kHz audio.
  - Limit: 16 kHz is the rate of its samples, not the 8 kHz RTP clock that [RFC 3551](https://www.rfc-editor.org/rfc/rfc3551.html) gives the payload type.
- **A live vCon export warns when idle compaction can reach a call first.**
  - Effect: the run says so at startup when `[limits] idle_compact_after_secs` is below the 120 seconds the export waits for a call that has not ended.

### Changed

- **The `Redaction:` line follows the export counts.**
  - Effect: each rule reports its own `Wrote N vCon container(s)` line, and the one redaction line comes after every count.
  - Was: it came before the single count.

### Fixed

- **The TUI filter dialog resolves filters the way every other surface does.**
  - Was: it parsed its expression directly, so it did not expand a built-in alias referenced from it.
  - Effect: it goes through the same resolver as `--filter`, REST and MCP, with the run's alias thresholds.
- **`--redact` works with export rules alone.**
  - Was: a batch run with a `[[vcon.rule]]`, `--redact` and no `--export-vcon` or `--export-vcon-when` was refused as exporting nothing.
  - Effect: sipnab writes the rules' containers redacted.
  - Limit: a run with `--redact` and no export of any kind is still refused, exit code 2.
- **The `--export-vcon` help names every media outcome.**
  - Was: it listed five outcomes and said no container points at media held elsewhere.
  - Effect: the help lists the outcome `referenced`, which a rule with `audio = "url"` gives.

## [0.5.215] - 2026-10-13

### Changed

- **Library: `HepOrigin` has a `sniffed_on_port` field.**
  - Effect: it is `Some` with the outer UDP destination port when `--hep-parse` unwrapped the datagram off the wire, and `None` from a `--hep-listen` socket.
  - Do: set it in code that builds a `HepOrigin`.

### Fixed

- **REST and MCP no longer hand out a vCon the run's `--content-deny-header` withholds.**
  - Was: `GET /v1/dialogs/{call_id}/vcon`, MCP `export_vcon` and the `sipnab://vcon/{call_id}` resource returned a call the batch export had denied.
  - Effect: REST answers `403` and names the header; MCP refuses the dialog by `call_id` with `not_enabled`.
  - Effect: MCP leaves the dialog out of a filtered export and counts it in the new `withheld_by_deny` field.
- **A live vCon export writes a call whose BYE it never saw.**
  - Was: the live export wrote a call only once it had ended, so a call whose BYE was lost was never written.
  - Effect: a call that has not ended is written once it has carried no SIP and no RTP for 120 seconds.
  - Effect: it is written again under the same name if the BYE or any other message arrives later.
  - Effect: the container's new `capture_completeness.call_ended` field is `false`; a `-I` export of a call still running says the same.
- **SRTP media sipnab could not decrypt is no longer exported as audio.**
  - Was: a stream whose payload type named G.711 kept the ciphertext, and the WAV export and a vCon `recording` decoded it as noise.
  - Effect: a stream whose SDP declares `RTP/SAVP`, `RTP/SAVPF`, `UDP/TLS/RTP/SAVP` or `UDP/TLS/RTP/SAVPF` keeps only payload sipnab decrypted.
  - Effect: with nothing decrypted the export carries no audio and says how many packets were not decrypted and how to supply a key.
  - Limit: with some decrypted, the audio is marked PARTIAL with the count of the others.
- **`--hep-parse` no longer opens the sniffed rtpengine port gate.**
  - Was: with `--hep-parse` on, an unwrapped `ng` mirror in a datagram to any UDP port could name a call and bind media.
  - Effect: it passes the same gate as a sniffed mirror: sipnab believes it only on the HEP port, 9060, and counts and warns the same way.
- **Six documentation statements that disagreed with sipnab.**
  - Was: `docs/mcp-tools-vcon.md` said `--export-vcon-when` rejects a filter alias, and `docs/vcon.md` said `-I` does not read a vCon file.
  - Was: `docs/vcon-harness.md` told operators not to use `--hep-parse` on a relay; the flag hides nothing.
  - Was: `docs/filter-dsl.md` counted 32 fields where the parser has 33, and described `header.<name>` nowhere.
  - Was: the Dialog Object in the `docs/rest-api.md` vCon sample had no `type`.

## [0.5.214] - 2026-10-12

### Added

- **`-I` reads stored vCon containers, and every surface analyzes them.**
  - Effect: a container `--export-vcon` or another producer wrote reads like a capture, as a file, a directory or a glob.
  - Effect: the dialog list, the ladder, `--report`, `--analyze`, `--json`, `--json-dialogs`, the TUI and MCP `open_capture` analyze the rebuilt SIP messages unchanged.
  - Effect: each rebuilt message carries `input_origin` `vcon`, shown as `origin=vcon`, and the TUI file browser lists `*.vcon.json`.
  - Limit: sipnab refuses `--cores` and a BPF filter for a set holding a container.
  - Docs: [Analyze a stored vCon](docs/vcon.md#analyze-a-stored-vcon), [Analyze a call from a stored vCon](docs/examples.md#analyze-a-call-from-a-stored-vcon).
- **A new blind finding, `rebuilt_from_vcon`, names what a container cannot reproduce.**
  - Effect: the capture analysis opens with it, one occurrence per container, quoting the producer's own caveat.
  - Limit: a container stores no RTP, so sipnab computes no media statistic; a rebuilt request carries `sip:request-uri-not-stored.invalid`.
  - Limit: header order across names, bodies other than SDP and headers the producer did not store do not come back.
  - Effect: a container that fails the draft-ietf-vcon-vcon-core-04 schema is still read when its SIP is readable; sipnab logs the finding.
  - Effect: the YANG module `sipnab-diagnosis` has a new revision, 2026-10-09, carrying the finding kind.
- **MCP `analyze_vcon` and `POST /v1/vcon/analyze` analyze a container given inline.**
  - Effect: both answer with one shared analysis: per dialog the `--json-dialogs` object, the signaling diagnosis and the ladder, and the capture analysis.
  - Effect: `not_recomputed`, `schema_findings` and the producer's `media_quality` rows, as `stored_media_quality`, come beside it.
  - Effect: the tool only reads, sits in the `vcon` bundle, leaves the loaded capture as it was and connects nowhere.
  - Limit: a container with no readable SIP gets `verdict: unreadable` and the reason; `limit` bounds the answer.
  - Docs: [`analyze_vcon`](docs/mcp-tools-vcon.md#analyze_vcon), [POST /v1/vcon/analyze](docs/rest-api.md#post-v1vconanalyze).
- **`--since` and `--until` scope a headless run to a time window.**
  - Do: `sipnab -N -I capture.pcap --report --since 2026-10-09T10:00:00Z --until 2026-10-09T11:00:00Z`.
  - Effect: the run keeps the dialogs whose first message falls in the half-open window `[since, until)`.
  - Effect: `--report`, `--json-dialogs`, `--analyze`, the per-message stream and `--export-vcon-when` all honor it; an empty window says so on stderr.
  - Limit: exit 2 for an `--until` not after `--since`, a value that is not [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html), or either flag without `-N`.
  - Docs: [Scope a run to a time window](docs/cli-reference.md#scope-a-run-to-a-time-window).
- **The filter DSL has a `time` field.**
  - Effect: it is the dialog's first-message instant, compared with a quoted RFC 3339 literal by `<`, `<=`, `>`, `>=` or `==`.
  - Effect: `time >= 'A' AND time < 'B'` selects what `--since A --until B` selects.
  - Effect: REST `/v1/dialogs` (`after`/`before`) and MCP `search_by_time` (`start`/`end`) read the bound with the same parser and rule as the flags.
  - Docs: [Time field](docs/filter-dsl.md#time-field).
- **An error-message reference.**
  - Effect: [Error messages](docs/errors.md) lists each message sipnab prints when it refuses a run or stops at startup.
  - Effect: the message template keys each entry, which gives what it means, what to do, and the exit code.
- **A Since column in the CLI reference.**
  - Effect: every flag row of [docs/cli-reference.md](docs/cli-reference.md) names the first release whose command line accepted the flag.
- **A source footer on every docs page of sipnab.com.**
  - Effect: each page links to its source file on GitHub and states the release that holds the last change to that file.

### Changed

- **Retained audio covers the whole call.**
  - Was: `--retain-audio`, and the terminal UI, kept the last 1500 frames of each stream, 30 seconds of 20 ms G.711.
  - Was: a 60-second call exported to WAV or vCon held its last 30 seconds and said PARTIAL.
  - Effect: each stream keeps every frame from the first, in every run that retains audio, live or from a file, `--cores` included.
  - Limit: `[limits] max_audio_frames` is unset by default; when set, it still caps each stream, and `0` is still refused.
- **A new `[limits] max_audio_bytes` budget bounds retained audio across every stream.**
  - Effect: the default is 1 GiB and the minimum 1 MiB; at the budget, sipnab releases the oldest stream's earliest frames first.
  - Effect: sipnab charges a 20 ms G.711 frame 264 bytes, so the default holds 40,672 call-seconds with media both ways.
  - Effect: that call's WAV note, export summary and vCon `media_note` then say `PARTIAL: the [limits] max_audio_bytes retention budget was reached and released N earlier frame(s)`.
  - Limit: with `--cores N` each worker gets 1/N of the budget.
  - Docs: [Audio retention budget](docs/config-reference.md#audio-retention-budget).
- **A live capture writing vCon containers releases each call's audio once it writes its container.**
  - Was: holding the audio until sipnab evicted the stream grew retention with the length of the run.
  - Effect: the container carries the audio, and a later export of that call says how many frames sipnab released and why.
- **A whole call can exceed the vCon inline media budget.**
  - Effect: a two-way G.711 call fits the 5 MiB `--vcon-max-inline-media` default for up to 122 seconds.
  - Limit: a longer one carries the existing out-loud refusal instead of the audio.
  - Do: raise `--vcon-max-inline-media` to what your store accepts.
- **The MCP tool reference is one page per tool bundle.**
  - Effect: [docs/mcp-tools.md](docs/mcp-tools.md) is the index: the ten bundles with a link to each page, byte costs, prompts and an alphabetical tool lookup.
  - Effect: `docs/mcp-tools-<bundle>.md` holds each bundle's tools; for example, [`rtp_stats`](docs/mcp-tools-core.md#rtp_stats) is in the `core` bundle.

## [0.5.213] - 2026-10-12

### Added

- **Guides for Asterisk and FreeSWITCH.**
  - Effect: [Use Asterisk as your voice stack's PBX](https://sipnab.com/docs/asterisk/) builds Asterisk 22.11.0 from source, runs it under systemd and proves a test call with audio both ways.
  - Effect: [Run sipnab beside Asterisk](https://sipnab.com/docs/asterisk-sipnab/) watches that call as its two legs in the report, the TUI, MCP, the REST API and Asterisk's own HEP.
  - Effect: [Use FreeSWITCH in your voice stack](https://sipnab.com/docs/freeswitch/) builds FreeSWITCH 1.11.3, with sofia-sip and spandsp, from source and bridges a test call with audio on both legs.
  - Effect: [Run sipnab beside FreeSWITCH](https://sipnab.com/docs/freeswitch-sipnab/) watches that call as two dialogs and four audio streams with `--portrange 5060-5080`, and receives FreeSWITCH's HEP.
  - Effect: every command in the four guides ran as written on clean Debian 13 and Ubuntu 24.04 machines with sipnab 0.5.211 from its release package.

### Changed

- **Breaking for library users: `McpArgs::mcp_transport` is a `sipnab::cli::McpTransport` enum, not a `String`.**
  - Effect: the command line accepts the same two values, `stdio` and `http`, and `--help` now describes each value.
  - Effect: no other transport can exist, so sipnab drops two later checks that could not print.

### Fixed

- **`-c` / `--calls-only` keeps only calls on every dialog output.**
  - Was: it applied only to the per-message printout, so `--json-dialogs` and `--report` still listed OPTIONS, REGISTER and SUBSCRIBE dialogs, and the TUI ignored it.
  - Effect: those outputs keep only dialogs an INVITE started, and the TUI opens with only INVITE checked in its filter dialog, as sngrep's `-c` does.
  - Limit: `-c` combines with `--filter` as an AND and, like `--filter`, does not narrow what `-O` writes.
  - Credit: Reported by Ihor Olkhovskyi ([@igorolhovskiy](https://github.com/igorolhovskiy)) in [#474](https://github.com/NormB/sipnab/issues/474).
- **`man sipnab` describes every option, environment variable and exit status of this build.**
  - Was: the page listed 27 of 329 options, named none of the environment variables that carry secrets, and printed "theterminalviewer(1)" in DESCRIPTION and SEE ALSO.
  - Was: its exit-status list was older than `docs/cli-reference.md`.
  - Effect: OPTIONS comes from the definitions `--help` prints, ENVIRONMENT from the table `--help` prints, and EXIT STATUS from the exit-code table in `docs/cli-reference.md`.
  - Effect: the fix reaches `man/sipnab.1` in the release archives and the deb, rpm and Homebrew packages.
- **`--help` names every environment variable sipnab reads.**
  - Effect: it ends with an ENVIRONMENT list, and values are never printed.
  - Effect: `--archive-password-file` names `SIPNAB_ARCHIVE_PASSWORD` and the `archive-password` systemd credential.
- **`--capture-tunnels=` with no port in the list says the list is empty.**
  - Was: it printed "Invalid --capture-tunnels port ''" instead.
- **`-x`/`--quiet-bad-parse` help names `SIPNAB_LOG=debug` as the way to see the notice it silences.**
  - Was: it said the notice was visible under `-v`, but that flag is `--invert` and changes no log level.
- **sipnab logs a panic in the TUI's processing thread with its message.**
  - Was: the log line read "Processing thread panicked: Any { .. }".
- **sipnab reports a bad `--ws-portrange` as a flag value, not a config value.**
  - Was: `--ws-portrange 80` printed "invalid config value: --ws-portrange: Expected format 'start-end' (e.g., '5060-5061'), got '80'" with no config file involved.
  - Effect: it prints "Invalid --ws-portrange: Expected format 'start-end' (e.g., '5060-5061'), got '80'", as `--portrange` does.
  - Limit: the exit code stays the same: 2 for the flag, 1 for `[capture] ws_ports`.
- **An unreadable `--tls-key`, `--srtp-keys` or `--dtls-keylog` names the OS reason.**
  - Was: the refusal named the file and stopped, as in "Failed to load --tls-key key.pem: reading TLS private key from key.pem".
  - Effect: it now says "No such file or directory" or "Permission denied", as `--keylog` already did.
- **The keybindings page documents every key the F1 help lists.**
  - Was: the Call List keys `g`, `m`, `c`, `e`, `b`, `o`, `f`, `x`, `a`, `B` and `N` had no row.
  - Was: the `Ctrl+L` alias of `F5` and the relay statistics `H` key had no row, and the nine views those keys open had no section.
  - Effect: they do now, and there is a section for the capture filter editor `B` opens.
- **The REST reference documents `filter`, `after` and `before` on `GET /v1/dialogs`.**
  - Was: the OpenAPI document declared all three, and the page's parameter table listed four parameters and omitted them.
- **The website's plugin page no longer requires `sipnab_dealloc`.**
  - Effect: the host never looks it up, and both plugin pages count three exports, not four.
  - Effect: the website's plugin and TLS capture pages come from `docs/`, so the TLS page carries the current `bpf` build requirements.
- **The build page's feature table lists `vcon` and `archive`.**
  - Effect: its `full` row lists all twelve members.
  - Effect: the install page's dependency column names the `rustls` that `api`, `metrics` and `vcon` pull in; its `hep` row names HEP v1 receive.
- **The release notes name every flag and REST route a release added.**
  - Was: these shipped without a release note that named them; the notes now list each with the release that added it, read from that release's tag.
  - Effect: 0.4.3: `--api-revoked-file`, `--api-signing-key-file`, `--api-token-ttl`, `--mcp-signing-key-file` and `--mcp-token-ttl`; 0.4.4: `--buffer-budget`; 0.5.0: `--panic-selftest`, a hidden flag that panics on purpose to test crash handling.
  - Effect: 0.5.96: `--findings-history`; 0.5.97: `--jitter-bad-ms`, `--jitter-warn-ms`, `--loss-bad-pct`, `--loss-warn-pct`, `--max-grouped-messages`, `--max-groups`, `--max-lost-sequences`, `--max-metadata-file-bytes`, `--mos-bad`, `--mos-warn`, `--rtt-bad-ms` and `--rtt-warn-ms`.
  - Effect: 0.5.98: `--scanner-answer-grace`, `--scanner-behavioral-probes`, `--scanner-enumeration-targets`, `--scanner-established-factor`, `--scanner-rejected-probes`, `--scanner-unanswered-probes` and `--scanner-window`; 0.5.99: `--cn-suppression-ratio` and `--max-tcp-buffer`; 0.5.100: `--exec-queue-depth`, `--fraud-volume-window`, `--fraud-wangiri-window` and `--leg-correlation-window`.
  - Effect: 0.5.125: `GET /v1/dialogs/{call_id}/vcon`; 0.5.130: `--mcp-audit-file`, `--redact-keep-prefix` and `--redact-key-file`; 0.5.148: `GET /v1/tfps/banned`; 0.5.170: `GET /v1/relay/stats`, `GET /v1/relay/stats/names`, `GET /v1/relay/stats/call/{call_id}` and `GET /v1/relay/compare/{call_id}`; 0.5.205: `--vcon-forward-interval` and `--vcon-forward-timeout`.

## [0.5.212] - 2026-10-12

### Added

- **MCP prompt `vcon-handoff`.**
  - Effect: it orders `capture_status`, `validate_filter`, `export_vcon` with the filter and `validate_vcon` on each container, then has the model record each container's `digest`.
  - Limit: the server serves it only when it loads the `core`, `signaling` and `vcon` tools.
  - Effect: the MCP tool reference lists every prompt, its steps and the bundles it needs.
  - Effect: a new table says which of seven tools answers which question.
  - Docs: [MCP tool reference](docs/mcp-tools.md#prompts), [Which tool finds calls](docs/mcp-tools.md#which-tool-finds-calls).
- **A byte budget for one whole MCP page.**
  - Was: `--mcp-max-rows` bounded the rows of a page and `--mcp-max-body-bytes` one body in a row, but nothing bounded the response as a whole.
  - Effect: `list_dialogs`, `find_problems`, `search_by_time`, `search_messages`, `tail_dialogs`, `get_dialog`, `reconcile_orphans` and the `rtp_stats` sweep take `max_response_bytes`.
  - Limit: sipnab clamps it to the new `--mcp-max-response-bytes` (`[limits] mcp_max_response_bytes`, default 1048576).
  - Effect: past it, a page drops whole rows from its end, keeps at least one, and answers `truncated: true`, `truncated_by: "bytes"` and a `next_cursor`.
  - Effect: the count matches `sipnab_mcp_tool_response_bytes_total`: the JSON page, the provenance note and the completeness fields.
- **`truncated_by` on every paged response.**
  - Effect: it is `rows` when the row limit cut the page, `bytes` when the byte budget cut it, and absent when neither cut it.
- **`reconcile_orphans` pages with a cursor.**
  - Effect: rows run oldest first by first packet, the order the `rtp_stats` sweep uses.
  - Effect: the response carries `returned`, `truncated_by` and `next_cursor`.
  - Effect: its `limit` is now clamped to `--mcp-max-rows`, as every other list tool's is.
  - Was: the tool documentation said rows ran most recent first; they ran in store order.
- **Response bounding names every tool that takes `limit` without a cursor, and why.**
  - Effect: `find_correlated` and `top_talkers` are rankings, `get_call_tree` is a walk from one call, and `describe_endpoint` orders on a key that moves.
  - Effect: `hep_senders` answers two lists with the bytes `GET /v1/hep/senders` returns.
  - Effect: TFPS's `log` command has no offset for `tfps_labels` to resume from.
  - Docs: [Response bounding](docs/mcp-tools.md#response-bounding).
- **`export_vcon` pages with a cursor and can leave the audio out.**
  - Effect: the response carries `next_cursor`, the `<created_at>|<Call-ID>` cursor `list_dialogs` uses, and the tool takes it back as `cursor`.
  - Effect: containers come back ordered by the dialog's `created_at`, then Call-ID.
  - Effect: `media: "omit"` builds signaling-only containers, each recording `media: "not-considered"` in its own completeness carrier.
  - Effect: `media: "inline"`, the default, is the behavior before this change.
- **The MCP resource `sipnab://vcon/{call_id}`.**
  - Effect: it reads one dialog as a vCon container, built by the same function as `export_vcon`.
  - Effect: it completes `call_id` from the Call-IDs the capture holds.
  - Limit: the server refuses it past the 8 MiB resource limit, and only a build with the `vcon` feature offers it.
- **The MCP tool `vcon_spool_status`.**
  - Effect: it counts the `--export-vcon-dir` spool: containers pending, delivered and failed, and the record `sipnab --vcon-forward` wrote beside each failed container.
  - Effect: it reads files and nothing else; it sends, fetches, moves and deletes nothing.
  - Effect: its answer is a snapshot dated by `as_of`, and the tool is in the `vcon` bundle.
- **`GET /v1/vcon/spool` and `sipnab --vcon-spool-status <SPOOL_DIR>`.**
  - Effect: they give the answer `vcon_spool_status` gives, from the same function, and neither moves a file.
  - Effect: the REST route is for a run started with `--api` and `--export-vcon-dir`; `limit` and `cursor` page it.
  - Effect: the command-line one-shot prints every failed record and exits.
  - Effect: the MCP tool also fences each store answer and cuts it to `--mcp-max-body-bytes`.

### Changed

- **Reading a capture file on one core is about 20% faster.**
  - Effect: a run with no `--cores` maps an unfiltered classic pcap and reads it in place, as `--cores 2` and above already did.
  - Limit: pcapng, compressed files, pipes and a run with a BPF filter still read through libpcap.
  - Effect: a single-core release build went from 0.96M (0.5.211) to 1.18M packets per second on a 535k-packet corpus; peak memory rose from 160.9 to 168.4 MiB.
  - Effect: a nanosecond-resolution pcap keeps all nine digits of each timestamp on one core; libpcap dropped the last three.
  - Docs: [Check how fast sipnab is](docs/benchmarks.md).
- **`--cores` names a record with a corrupt capture timestamp in the capture-quality summary.**
  - Was: a `--cores` run reported no corrupt timestamp where the default reader reported one.
  - Effect: both readers stamp such a record with the wall clock, count it, and keep it.
- **The vCon guides describe only what the forwarder does now.**
  - Effect: `docs/vcon-store.md` and `docs/vcon.md` no longer describe how earlier releases changed the copy sent to vcon.store.
  - Effect: the 0.5.208 and 0.5.209 entries below no longer list that behavior; vcon.store accepts every container as sipnab writes it.
- **Breaking: `get_dialog` pages with the opaque string cursor the other paged tools use.**
  - Was: `cursor` and `next_cursor` were the integer index of a message.
  - Effect: they are `<RFC 3339>|<Call-ID>#<message index>`, the shape `search_messages` hands out.
  - Do: pass the cursor back unchanged; an integer `cursor`, a malformed one or one issued for a different dialog fails with `invalid_params`.
  - Effect: the response gains `returned`, `truncated`, `truncated_by` and `first_index`, the index of the page's first message, for `get_message`.
  - Effect: it keeps `complete` and `total_messages` and now carries `schema_version: 2`; earlier responses carried no `schema_version` field.

### Fixed

- **The RTP Streams table header is readable on the default theme.**
  - Was: its column labels took the terminal's default color, gray on most terminals, on the bright cyan band.
  - Was: the call list header had white on cyan at about 2.9:1.
  - Effect: both table headers now take black or white, whichever has the higher WCAG 2 contrast ratio against the band; on cyan, black, about 7.2:1.
  - Credit: Reported by liwangob ([@WangKLi](https://github.com/WangKLi)) in [#470](https://github.com/NormB/sipnab/issues/470).
- **`--run-provenance-file` no longer replaces the node name with the host name.**
  - Was: the record read the node name before sipnab applied `--node-name` or `[capture] node_name`.
  - Was: the record and every vCon of the run named the system host name.
  - Effect: sipnab reads the config file and declares the node name before it writes the record.
- **`--call-report` prints the SIPREC recording block in its text and Markdown forms.**
  - Was: it printed the block only in its JSON form.
  - Docs: [See who is on a recorded call](docs/examples.md#see-who-is-on-a-recorded-call).
- **`explain_attribution` reports a relay endpoint sniffed off a capture interface as `port-gated-only`.**
  - Was: it gave such an endpoint the HEP listener's posture, `hmac-verified` or `plain-secret`, though the listener never saw the datagram.
  - Effect: only an endpoint the listener delivered (`input_origin: hep`) takes that posture.
- **`--report` names the SIP a port gate set aside.**
  - Was: sipnab reported it on stderr, by `--analyze` and in a vCon, but not in the report.
  - Effect: the report's `INCOMPLETE RUN` block names each count: SIP on ports outside `--portrange`, and SIP over WebSocket outside the WebSocket port set.
  - Effect: the `--json-dialogs` `sipnab_run` record carries them under `port_gate`; neither changes the exit status.
- **A diagnostic alias in the config file's `[filter] expression` works as it does on `--filter`.**
  - Was: sipnab refused `expression = "short-calls"` at load with "unexpected input at position 0" and exit 1, while `--filter short-calls` ran.
- **`--vcon-digest` implies `--no-cli-print`.**
  - Was: with `-N` and no `--no-cli-print`, sipnab printed every SIP message on stdout beside the digests.
  - Was: `sha256sum -c SHA256SUMS` on the redirected output, as the help describes, reported the message lines as improperly formatted.
- **`--export-vcon`'s help lists all five `capture_completeness.media` values.**
  - Was: it left out `withheld-by-redaction`.
- **Two `--redact` examples in `docs/cli-reference.md` run.**
  - Was: both omitted `--export-vcon-when`, which sipnab requires with `--export-vcon-dir`, so they exited 2.
- **The docs describe what the code does.**
  - Effect: a build without the `vcon` feature leaves `export_vcon` and `validate_vcon` out of the tool list; it does not refuse them.
  - Effect: `--filter` does not narrow what `-O` writes; a BPF filter does.
  - Effect: the docs describe the name popup's `Tab`, `Shift+Tab` and `Esc` keys.
- **The homepage's notes list takes the newest how-tos and feature notes together, by date.**
  - Was: it took the how-tos first, so no feature note could appear.
- **MCP reports a relay's HEP-delivered endpoints with the trust the HEP listener's authentication gives them.**
  - Was: MCP reported every endpoint a relay asserted over HEP as `port-gated-only`, including runs with `--hep-auth-mode hmac` and a secret.
  - Effect: the trust is `hmac-verified` with `hmac` and a secret, `plain-secret` with a secret and the default mode, and `port-gated-only` when sipnab checks no secret.
- **`server_capabilities` reports `mcp_allow_relay_query` and `hep_delivery_trust` in its `runtime` block.**
  - Effect: they sit beside the other opt-ins.
- **The MCP help and guides no longer say only one tool transmits or writes.**
  - Was: the `query_relay` description, the `--mcp-allow-save-findings` help and the MCP guides said one tool alone transmits or writes, or that no tool transmits.
  - Effect: `query_relay`, `relay_stats` and `relay_compare` all transmit to the relay, and several tools besides `save_findings` change state or write files.
- **The `--export-vcon` help no longer says no party carries a `name`.**
  - Effect: the exporter writes a party `name`, beside `validation: "none"`, when the `From` or `To` header carried a display name, quoted or bare.
  - Limit: the exporter never takes a name from the user part of the URI.
  - Was: the help text, the `--export-vcon` row of `docs/cli-reference.md` and the `vcon` feature row of `docs/internals/build-ci-release.md` still denied it.
- **A vCon callee's `sip_user_agent` no longer comes from a proxy.**
  - Was: the exporter read the callee's `User-Agent`/`Server` and `Contact` from the first response, through a proxy its own hop-by-hop `100 Trying` ([RFC 3261 section 16.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.7)).
  - Was: a call through OpenSIPS exported the proxy's `Server` banner as the callee's software and no callee `Contact`.
  - Effect: both come only from messages the callee sent; a callee that names no software gets no `sip_user_agent`.
  - Effect: those are a response from 101 to 699 carrying the dialog's remote `To` tag, or a request carrying that tag as its `From` tag.
  - Effect: this changes every `--export-vcon`, `--export-vcon-when` and MCP `export_vcon` container for a call that crossed a proxy.
- **A live vCon run no longer ends with `Wrote 0 vCon container(s)`.**
  - Was: a live `--export-vcon-when` run that ended on its own (`--duration`, `--autostop`) printed a count of zero though its sweeps had written every container.
  - Effect: it prints `Wrote no further vCon containers to '<dir>' at the end of the run; N container(s) were written there as their calls ended.`
  - Effect: when both wrote, it gives the end-of-run count and the total; runs without live sweeps print the line they did.
- **An output the drop user cannot create fails the run at startup.**
  - Was: sipnab opened `-O` at the first packet, `--export-vcon-dir` and `--vcon-out` when a call or the run ended, and `--redact-map` at the end.
  - Was: with a directory the drop user could not write, a root run read packets and then exited `1` on `Permission denied`.
  - Effect: right after the drop, before the first packet, sipnab checks it can create each output and otherwise exits `1` with the same message.
  - Effect: the check creates nothing, and the drop user still creates the outputs after the drop.
- **Two calls that reuse the same media ports and SSRC are two sets of streams.**
  - Was: sipnab keyed a stream on its SSRC and socket pair alone, so it counted a second call reusing both into the first call's streams.
  - Was: `--report` showed one stream per direction across both calls, and the second call had no media at all.
  - Effect: a stream ends when SDP from a different Call-ID renegotiates one of its ports after it began; the next packet starts the later call's stream.
  - Effect: `--report`, `--json-dialogs`, `GET /v1/streams` and MCP `rtp_stats` list each call's streams with that call's packets.
  - Effect: `StreamKey` gains a `session` field, and `StreamStore::get_live` returns the stream that a packet belongs to now.
- **The `--report` stream tables stay aligned with long values.**
  - Was: the Codec column was eight characters wide, so a `telephone-event` row pushed every later column of that row to the right.
  - Was: an IPv6 socket did the same to the Source and Destination columns of both stream tables.
  - Effect: each column widens to its longest value; a table of short values prints as before.
- **MCP prompts named tools the server did not load.**
  - Was: `prompts/list` served every prompt, whatever `--mcp-tools` selected; under `core`, `triage-outage` told the model to call `show_evidence`, which `core` does not register.
  - Effect: the server serves a prompt only when it has registered every tool the prompt's text names.
  - Effect: `prompts/get` on one that is not refuses with -32602 and names the missing tools and the bundles that hold them.
- **The MCP tool reference listed `actions_revert` among the tools that omit `source_exhausted`.**
  - Was: the code's list does not hold `actions_revert`.
  - Effect: the paragraph names the eighteen tools the code lists.
  - Effect: the table of tools without a cursor, which named two tools, lists the eight that lack a cursor or a total.

## [0.5.211] - 2026-10-11

### Changed

- **`--vcon-forward-kind vcon-store` sends each container unchanged.**
  - Effect: for any kind, the forwarder no longer sends `extensions` as an object or refuses a Dialog Object without `type` or `parties`.
  - Effect: vcon.store accepted `extensions` as an array of strings and a `recording` Dialog Object without `parties` when measured on 2026-10-09.
  - Limit: a store that still refuses the array form answers `400`; that container, and a `409` one without a replace URL, goes to the failed directory.
  - Do: for the `409` the store answers for a uuid it already holds, give `--vcon-forward-replace-url <base>/v1/vcons/{uuid}` to send the container there with `PUT`.
  - Docs: [Send sipnab's vCons to vcon.store](docs/vcon-store.md#the-measurements), with the measurements of 2026-10-09 and 2026-10-11.

## [0.5.210] - 2026-10-10

### Changed

- **`--seccomp enforce` refuses to start when no enforcing filter is in force.**
  - Was: it warned "No filter is in force" and captured unfiltered with no `SIPNAB_SECCOMP_ALLOWLIST`, an unreadable or invalid list, or a filter the kernel refused.
  - Effect: it prints the reason and exits with status 1, as `--sandbox required` does without a sandbox.
  - Was: 0.5.166 described it as refusing without a list; the code did not do that.
  - Effect: any run that passed `--seccomp enforce` without a usable allowlist now stops instead of capturing.
- **The homepage explains how sipnab works first.**
  - Effect: "How sipnab fits together" follows the hero: what sipnab reads, what it works out, and where you read the answer.
  - Effect: the sections after it run in a visitor's order, and install still comes before the AI-agent demos, which need a source checkout.

### Added

- **Two overview pages on sipnab.com: Features and Deployments.**
  - Effect: `/features/` lists, for each feature, what sipnab does, the flag or setting that turns it on, and the page that documents it.
  - Effect: `/deployments/` describes four reference topologies: one host, a fleet of SIP servers sending HEP, an observability stack, and AI agents over MCP.
  - Effect: it links each topology to the guides that set it up and adds no commands of its own; the site footer links both pages.
- **The homepage shows sipnab's GitHub star count on its "View on GitHub" button.**
  - Effect: the deploy reads the count from the GitHub API.
  - Limit: a local build, or a deploy whose API call failed, shows the button without a count.

### Fixed

- **Diagram edge labels on sipnab.com meet WCAG AA contrast.**
  - Was: flowchart edge labels drew `#cbccc6` text on a `#585858` background, a ratio of 4.4:1, under the 4.5:1 minimum.
  - Effect: the label background is `#2d3640`, which measures 7.58:1, on every docs page with a flowchart that labels its edges.
- **Four documented commands that start a HEP listener now start.**
  - Was: each bound `-L 0.0.0.0:<port>` with neither `--hep-allow` nor `--hep-auth-file`, so sipnab refused: "HEP listener refuses to start: --hep-listen 0.0.0.0:9060 is non-loopback".
  - Effect: each passes `--hep-allow 192.0.2.0/24` and says to replace it with the proxies' addresses.
  - Effect: the commands are the `sipnab-mcp.service` units of `docs/mcp-deploy.md` and `docs/mcp-estate.md`, the HEP-plus-metrics command in `contrib/observability/README.md` and the CLI reference's collector example.
  - Effect: the two units also dropped `--hep-parse`, which unwraps HEP inside captured traffic and does nothing beside `-L`.
- **`--seccomp`'s help and the CLI reference describe `enforce`.**
  - Was: both said the killing mode was not implemented; `enforce` shipped in 0.5.166.
  - Effect: they say what it does, and that without `SIPNAB_SECCOMP_ALLOWLIST` it installs no filter, logs a warning and the run continues unfiltered.
- **The cookbook's Grafana recipe no longer calls two wired metrics empty.**
  - Was: it said `sipnab_responses_total` and `sipnab_security_alerts_total` exist in name only.
  - Effect: sipnab records both: every response class appears on every scrape at `0` or above, and an alert type appears once it has fired.
- **The REST API's `filter` parameter accepts the named filter aliases.**
  - Was: `GET /v1/dialogs?filter=problems` answered `400 unexpected input at position 0`, though `--filter problems`, the MCP `filter` argument and the OpenAPI example accept that alias.
  - Effect: `/v1/dialogs`, `/v1/aggregate`, `/v1/dialogs/rates` and `/v1/talkers` compile `filter` the way the command line and the MCP tools do.
  - Limit: a name that is not an alias is still a `400` naming the text.
- **An alias given to the MCP or REST `filter` uses the run's thresholds.**
  - Was: the servers expanded `slow-setup`, `problems` and `short-calls` with the shipped thresholds.
  - Was: `--pdd-threshold`, `--loss-bad-pct`, `--jitter-bad-ms`, `--fraud-short-call` and their config keys changed what `--filter` selected, but not what the MCP `filter` argument selected.
  - Effect: both servers receive the thresholds the command line resolves.
- **A non-INVITE dialog reports its final status.**
  - Was: `final_status_code` read only responses to INVITE, so a `PUBLISH` refused with 489, a `SUBSCRIBE`, a `MESSAGE`, an `OPTIONS` or a `REGISTER` showed no final status.
  - Effect: a dialog without an INVITE reports the final response to the request that opened it; it skips an answered challenge, as before.
  - Effect: this reaches the TUI compare view (`c`), `--json-dialogs`, `--report`, the REST dialog routes, the MCP dialog tools and the `response_code` filter field.
  - Limit: call counts (seizures, answered, failed) still count INVITE dialogs only.
- **The TUI names the source of the capture filter after a `B` re-scan.**
  - Was: the TUI marked a filter applied by re-scanning a capture file `[live capture]`, though no live capture ran.
  - Effect: status line 2 marks it `[file re-scan]`, and keeps `[live capture]` for a file opened with `O` while a live capture runs behind it.
  - Effect: it adds no marker when a session started on files opens another.

## [0.5.209] - 2026-10-09

### Added

- **MCP over HTTP serves beside the TUI.**
  - Do: `sipnab -I capture.pcap --mcp --mcp-transport http` opens the TUI and serves MCP from the same process; both read the same dialogs and streams.
  - Effect: the status line shows the address MCP listens on, including the port the kernel picked for `--mcp-bind 127.0.0.1:0`.
  - Effect: quitting the TUI stops the server; the HTTP rules stay the same, and a non-loopback bind still needs a token.
  - Effect: `security_findings` beside the TUI reports the detectors the TUI armed, and `source_exhausted` turns `true` once sipnab has read the file.
  - Docs: [Query a capture over MCP while the TUI is open](docs/mcp.md#query-a-capture-over-mcp-while-the-tui-is-open).
- **With the TUI up, sipnab refuses five MCP opt-in flags.**
  - Effect: it refuses `--mcp-allow-shutdown`, `--mcp-allow-open-capture`, `--mcp-allow-tls-capture`, `--mcp-allow-save-findings` and `--mcp-allow-relay-query`.
  - Effect: the refusal names each flag and `-N`; each flag acts on the process or the relay that the operator at the terminal owns.
- **`--vcon-fetch` reads stored vCons back by uuid.**
  - Do: `--vcon-fetch <UUID>...` reads each container from the store at `--vcon-fetch-url`; use `-` for uuids on standard input.
  - Effect: it writes each one to `<uuid>.vcon.json` in `--vcon-fetch-out`, mode `0600`, and never replaces a file without `--vcon-fetch-overwrite`.
  - Effect: `--vcon-fetch-kind` names the store: `vcon-store`, `conserver`, `vcon-mcp`, or `generic`, a URL template holding `{uuid}`.
  - Limit: it is a separate process, like the forwarder; it captures nothing, and sipnab refuses it beside any capture flag.
  - Docs: [Fetch a stored vCon](docs/vcon.md#fetch-a-stored-vcon).
- **`--vcon-fetch` checks each container against the schema and exits as the forwarder does.**
  - Effect: sipnab checks each container against the vendored schema; it writes and reports one the schema refuses, and the run then exits `1`.
  - Effect: exit codes follow the forwarder's: `0`, `1`, `2` for refused settings, and `3` for a refused credential, after which it fetches nothing more.
  - Effect: `--vcon-fetch-auth-file`, `--vcon-fetch-ca`, `--vcon-fetch-timeout`, `--vcon-fetch-max-size` and `--vcon-fetch-max-response-head` each have a `[vcon_fetch]` key.

### Changed

- **Breaking: `--mcp --mcp-transport http` without `-N` opens the TUI.**
  - Was: it used to imply `-N`.
  - Do: add `-N` to a unit or script that runs without a terminal; without it the run exits 1 saying the TUI could not start.
  - Effect: every invocation in the shipped documentation, unit files and scripts already carries it; `--mcp` with the stdio transport still implies `-N`.
- **A refused or busy `--mcp-bind` stops the run at startup, exit 2.**
  - Was: a port in use, or a non-loopback bind with no token, was only logged, after the run had started.
  - Effect: sipnab binds the listener before the servers thread starts, as `--api` already worked.

### Fixed

- **A stdio MCP client receives the reply to a `shutdown_server` that stops the process.**
  - Was: the process could exit before it wrote the reply, and the client read end of file in place of `would_stop: true`.
  - Effect: over stdio, sipnab sets the shutdown flag after it has written the reply to stdout; the HTTP transport stops as it did before.
  - Effect: this reaches `--mcp` over stdio with `--mcp-allow-shutdown`, on a confirmed or unconfirmed real stop (`dry_run=false`).
- **A `--redact` export no longer names its files after the original Call-ID.**
  - Was: a redacted container whose `sip_call_id` was a pseudonym got a name such as `1-1966_10.0.2.20-1cc03f180ff8a774.vcon.json`, built from the Call-ID on the wire.
  - Was: the original Call-ID and its host address appeared in the spool, the `--vcon-digest` lines, and the forwarder's `delivered/`, `failed/`, `error.json` records and log lines.
  - Effect: under `--redact`, the name comes from the Call-ID pseudonym the container carries, with the same SHA-256 suffix that keeps names unique.
  - Limit: an export without `--redact` keeps its existing names.
- **The vCon documentation describes what the exporter does.**
  - Was: `docs/vcon.md` said two Call-IDs that differ only in replaced characters share one file name; the SHA-256 suffix gives them two.
  - Was: the exporter's module documentation and the vCon design page said a party never carries a `name`.
  - Effect: a party carries the `From` or `To` display name when the wire had one, with `validation: "none"` beside it.
- **A call challenged for credentials keeps its parties on the vCon recording.**
  - Was: the remote tag was the first `To` tag seen, for a challenged call a `401` or `407`, which creates no dialog ([RFC 3261 section 12.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-12.1)).
  - Was: `--retain-audio` exported the call audio with no `parties` and the challenge's tag in `sip_to_tag`, a Dialog Object vcon.store refuses.
  - Effect: the remote tag comes from the strongest evidence: a 2xx answer to the opening request, then a 101-199 response to it, then any other tag.
  - Effect: `tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap` now exports `parties: [1, 0]` and `sip_to_tag: as0b1a917b`.
  - Effect: this reaches `--export-vcon`, `--export-vcon-dir`, MCP `export_vcon` and `GET /v1/dialogs/{call_id}/vcon` when the first response carried a `To` tag the answer lacked.

## [0.5.208] - 2026-10-09

### Added

- **The MCP `find_in_captures` job bounds are operator settings.**
  - Effect: `--mcp-sweep-max-running` / `[limits] mcp_sweep_max_running` sets how many sweeps one server runs at once: default 4, accepted 1 to 64.
  - Effect: `--mcp-sweep-max-held-results` / `[limits] mcp_sweep_max_held_results` sets how many finished results wait for a poll: default 16, accepted 1 to 256.
  - Effect: `--mcp-sweep-result-retention-secs` / `[limits] mcp_sweep_result_retention_secs` sets how long a finished result waits: default 600, accepted 1 to 43200 (twelve hours).
  - Was: the source fixed the three at those defaults.
  - Effect: the flag overrides the key; a refusal for the running bound or an unknown job id reports the configured values and names the settings.

### Changed

- **vCon export and validation follow [draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04) (September 7, 2026) instead of `-03`.**
  - Effect: the syntax version stays `"0.4.0"`, which `-04` also requires; `start` is no longer required on a Dialog Object.
  - Effect: every Dialog Object now names its `type`; `-03` allowed one without, and `-04` does not.
  - Effect: a call with no media and no observed failure is the `recording` placeholder of [section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3), with no `body`, `url` or `mediatype`.
  - Effect: the unseen consultative call of an attended transfer was `{}` and is now `{"type": "recording"}`.
  - Do: a consumer that selects `type == "recording"` and reads the content has to check that `body` or `url` is present.
- **`validate_vcon`, `POST /v1/vcon/validate` and `clients/python/vcon_validate.py` enforce the rules `-04` added.**
  - Effect: per-type prohibitions on Dialog Objects (for example `parties` or `session_id` on a `transfer`), `disposition` on `incomplete`, and `recordings` on `recording-set`.
  - Effect: `encoding` and `mediatype` beside a non-empty `body`, `content_hash` beside a `url`, and `button` on `keydown` and `keyup` events.
  - Effect: single-integer transfer indices, `redacted` and `amended` never together, and `uuid` on an `amended` object with no `url`.
  - Effect: the vendored schema is the working group's `-04` file unchanged; THIRD-PARTY-NOTICES.md records it, and the binary compiles it in.
  - Effect: section 7 of `docs/design/vcon.md` inventories the `-03` to `-04` changes, where the Appendix C CDDL contradicts the prose, and the questions `-04` leaves open.
- **Breaking for clients of the validator: the responses move to `schema_version` 2.**
  - Effect: the `validate_vcon` and `POST /v1/vcon/validate` responses lose the `deviations` and `explanations` members and the `valid-except-documented-deviation` verdict.
  - Effect: `verdict` is `valid` or `invalid`, and every finding is in `errors`.
  - Limit: a container written by an earlier sipnab with a type-free or empty Dialog Object is now `invalid`.

### Fixed

- **A `--report` run on RTP without SIP told the operator to pass `--report`.**
  - Was: the run summary ended with `No SIP signaling found, but N RTP packets across M stream(s) were parsed. Use --report to see stream details.`
  - Effect: when the run prints the report, the summary states the counts and leaves out the second sentence; without `--report` the message stays the same.
- **A `tcp` or `tls` `--hep-send` connect no longer waits for the operating system's limit.**
  - Was: the dial had no time limit; a collector that drops the request held it about 127 seconds on Linux with the default six SYN retries.
  - Was: the dial runs on the thread that forwards packets, so for that time it sent, counted and stopped nothing.
  - Effect: every connect gives up after 3 seconds, which covers the request and one retransmission a second later ([RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.html)).
  - Effect: a connect that gives up counts as a `connect` failure, as a refused one does; the next packet dials again.
  - Limit: for `--hep-send` with `--hep-send-transport tcp` or `tls`, a fixed value with no flag or key, as is the 10-second TLS handshake limit.
- **sipnab read HEP v1 and v2 packets at the wrong offsets, and refused HEP v1.**
  - Was: the version 2 reader took the ports from bytes 2 to 5 and two IPv4 addresses from bytes 6 to 13.
  - Was: it assumed IPv4 and UDP, never read the time, and every message it produced began with header bytes and did not parse as SIP.
  - Effect: bytes 2 and 3 hold the address family and the IP protocol, bytes 4 to 7 the ports, and the addresses follow from byte 8.
  - Effect: sipnab reads the family, IP protocol, IPv4 or IPv6 addresses and, for version 2, the time and the capture ID; HEP v3 is as before.
  - Effect: a version 2 message takes the time its packet carries; a version 1 message takes the time sipnab received or sniffed it.
- **sipnab accepts the HEP v2 packets `sngrep` sends.**
  - Effect: sipnab does not read the header length byte, where those packets carry one byte of the total datagram length.
  - Effect: the header size follows from the family byte alone, as in Kamailio's receiver; the IP protocol byte gives the transport by the HEP v3 rule.
  - Effect: sipnab reads the version 2 time as `tv_sec` and `tv_usec`, little-endian, as Kamailio reads them.
  - Limit: sipnab refuses, naming the field, a packet whose family is neither IPv4 nor IPv6 or that ends inside its addresses or time header.
  - Effect: this reaches any sender configured for HEP version 1 or 2, read with `--hep-listen` or `--hep-parse`.

## [0.5.207] - 2026-10-08

### Added

- **The MCP `find_in_captures` limits are operator settings.**
  - Effect: `--mcp-sweep-max-files` / `[limits] mcp_sweep_max_files` sets the ceiling for the per-call `max_files`: default 20, accepted 1 to 4294967295.
  - Effect: `--mcp-sweep-deadline-ms` / `[limits] mcp_sweep_deadline_ms` sets the ceiling for `deadline_ms`: default 30000, accepted 1 to 43200000 (twelve hours).
  - Was: both stayed at 20 files and 30000 ms, so a sweep of more than 20 rotated files could not reach the older ones.
  - Effect: the flag overrides the key, and the response carries a new `limits` object with the values the sweep ran under.
- **Breaking: an MCP `find_in_captures` sweep is a background job.**
  - Effect: the call waits up to its new `wait_seconds` (default 30, clamped to `--mcp-max-wait-seconds`) and returns the result when the sweep finishes in that time.
  - Effect: otherwise it returns a `job_id` with `status: "running"` and `progress` (`files_examined`, `files_total`, `elapsed_ms`).
  - Effect: the new `find_in_captures_status` tool polls a job and hands over the finished result once; the new `cancel_find_in_captures` tool stops one.
  - Do: a client that reads `sweep` checks `status` first; the `schema_version` 2 response leaves out `sweep` while the job runs.
  - Limit: at most four sweeps run per server, a finished result stays 600 seconds, and at most 16 results wait for a poll.
- **A `find_in_captures` sweep stops before its next packet on deadline, cancel or SIGTERM.**
  - Effect: `stopped_because` gains `canceled` and `shutdown`.

### Changed

- **Breaking: a refused config value exits 1 wherever startup refuses it.**
  - Was: these exited 2: `[capture] portrange`, `[filter] expression`, `[actions] tfps`, `[mcp] tools`, `[security] alert`, and a `[vcon_forward] url` or `replace_url`.
  - Was: half a TLS pair written in `[api]`, `[mcp]` or `[metrics]` also exited 2.
  - Effect: each exits 1, the code the exit status table gives a refused configuration; the same value given as a flag still exits 2.
  - Do: a script that tested for 2 after one of these keys reads 1.
  - Effect: sipnab checks `[filter] from` and `[filter] to` when the file loads, and an unknown `[security] alert` rule names the key.
- **Breaking: `--keylog` naming a file sipnab cannot read stops the run.**
  - Was: it logged an error, and the run went on without decrypting anything, exit 0.
  - Effect: `--keylog`, `--tls-key` and `--dtls-keylog` exit 1 with `Failed to load --<flag> <path>: <reason>`.
- **Breaking: sipnab refuses a zero `--snaplen`, `--buffer`, `[capture] snaplen` and `[capture] buffer`.**
  - Was: `--snaplen 0` keeps no byte of any packet and `--buffer 0` asks the kernel for no ring; both started and captured nothing usable.
  - Effect: the flags exit 2, and `[capture] snaplen = 0` and `[capture] buffer = 0` exit 1.
  - Effect: `--count 0` and the `[limits]` counts follow the same rule.
- **Breaking: startup refuses an empty TLS path for the REST API, MCP or metrics.**
  - Was: `--api-tls-cert ""` and `--api-tls-key ""`, their `--mcp-` and `--metrics-` forms, and an empty `tls_cert` or `tls_key` in `[api]`, `[mcp]` or `[metrics]` passed.
  - Was: the run started and failed when the listener opened the file.
  - Effect: the flags exit 2 and the keys exit 1, as the `[hep]` TLS paths already did.
- **Breaking: the command line refuses HEP options for a side the run does not start.**
  - Effect: `--hep-allow`, `--hep-rate-limit`, `--hep-rate-limit-per-peer` and `--hep-hmac-window` need `--hep-listen`; `--hep-id` needs `--hep-send`; `--hep-auth-mode` and `--hep-auth-file` need one of the two.
  - Was: sipnab accepted each without it, and it did nothing.
  - Limit: `-E` is not enough: it reads no allowlist, rate limit or credential.
  - Effect: a config file is not refused, since one file serves runs with and without a listener; each such key gets a startup warning naming it.
  - Effect: warned are `[limits] hep_rate_limit`, `[security] hep_hmac_window_secs`, `[hep] tls_cert` and `tls_key` without `--hep-listen`, and `[hep] tls_ca` and `tls_extra_ca` without `--hep-send`.
- **`--names` and `[names] hosts_file` load through one resolver.**
  - Effect: sipnab warns about a `hosts_file` that startup accepted and that later fails to load, as it does for a `--names` file.
  - Was: it skipped the file without a word.

### Fixed

- **`-H` over UDP no longer loses a datagram to an earlier one's ICMP error.**
  - Was: on a connected UDP socket, the ICMP port-unreachable answer to one datagram made the next send fail with `ECONNREFUSED`, and sipnab lost that datagram.
  - Was: `sipnab -N -I tests/fixtures/sip_call.pcap -H 127.0.0.1:19063` with nothing bound reported `4 packet(s) sent, 3 failed (write 3)`.
  - Effect: each datagram goes from an unconnected socket, and the same run reports 7 sent and none failed.
  - Limit: TCP and TLS export work as before.
- **A HEP packet that carries no time keeps the receive or capture time.**
  - Was: on `-L` and `-E`, a HEP v3 packet without `TS_SEC`/`TS_USEC` chunks parsed as 1970-01-01T00:00:00Z, and a HEP v2 packet took the time sipnab parsed it.
  - Effect: without a `TS_SEC` chunk, `-L` uses the time the packet arrived and `-E` the time sipnab captured the wrapper.
  - Effect: a capture file read later keeps its own times; `HepPacket::timestamp` is now an `Option`.
  - Limit: the HMAC replay window reads the token's own timestamp and behaves as before.
- **Breaking: an `[vcon_forward] auth_file` the forwarder cannot use exits 1.**
  - Was: a key naming a credential file sipnab cannot read, or that holds no credential, stopped `--vcon-forward` with exit 2.
  - Effect: the key exits 1, as every other refused config value does; `--vcon-forward-auth-file` still exits 2.
- **Breaking: sipnab refuses an empty `--node-name` and an empty `[capture] node_name`.**
  - Was: sipnab passed over `--node-name ""` for the config file's `[capture] node_name` or the hostname, and over `node_name = ""` for the hostname, saying nothing.
  - Effect: the flag exits 2 at parse, as the listener TLS path flags do, and the key exits 1 when the file loads.
  - Effect: each refusal names its setting.
  - Limit: a value of only whitespace still passes to the next source.
- **`--exec-rate-limit` and `--api-max-conn` say that `0` means no limit.**
  - Was: neither the help text nor the reference row said so.
  - Was: the `--api-max-conn` text said it bounds connections; it bounds requests handled at once and answers 503 past it.
- **The exit status tables name both meanings of exit 3.**
  - Was: the CLI reference named only the lint gate, and the man page only the vCon forwarder's `401`/`403` stop.
- **`find_in_captures` no longer blocks every other MCP call and REST request while it reads.**
  - Was: the sweep read its files on the one thread that serves REST and MCP, so it answered no other request until the sweep ended.
  - Effect: the sweep reads on its own thread.

## [0.5.206] - 2026-10-07

### Security

- **`--help` no longer prints secrets from the environment.**
  - Was: with `SIPNAB_API_KEY`, `SIPNAB_API_SIGNING_KEY`, `SIPNAB_MCP_SIGNING_KEY` or `SIPNAB_HEP_AUTH` exported, `sipnab --help` printed the value beside the flag (`[env: SIPNAB_HEP_AUTH=<value>]`).
  - Effect: help names the variable only.
- **`--run-provenance-file` no longer records secrets.**
  - Was: the record held the command line as given, so `--hep-auth <key>`, `--api-key=<key>` and the other flags taking a secret inline wrote it to the file.
  - Effect: sipnab records their values as `[redacted]`.
- **sipnab no longer echoes or records the user name and password in a URL.**
  - Was: the refusal of `--vcon-forward-url https://user:pass@host/` quoted the whole URL, password included, and the run provenance record kept any URL argument as given.
  - Effect: every refusal of a forwarder URL shows the user name and password as `[redacted]`.
  - Effect: so does every URL argument in the provenance record (`--flag value` and `--flag=value`).

### Added

- **The vCon forwarder takes its settings from `sipnab.toml`.**
  - Effect: a `[vcon_forward]` section has a key for each forwarder flag that is not per-run; a flag overrides its key, and `--dump-config` shows them.
  - Effect: the keys are `kind`, `url`, `replace_url`, `auth_file`, `ca`, `done`, `failed`, `interval`, `timeout`, `compat`, `backoff_first`, `backoff_cap`, `max_response_head` and `max_error_body`.
  - Effect: sipnab checks each key by the rule its flag follows.
  - Effect: `--vcon-forward` no longer requires `--vcon-forward-url` and `--vcon-forward-auth-file` on the command line.
  - Limit: without a URL or a credential from either source, sipnab refuses the run with exit 2, naming the flag and the key.
- **`--vcon-forward-kind` (`generic`, `vcon-store`, `conserver`) and `[vcon_forward] kind`.**
  - Effect: a kind supplies the ingest path for a base URL: `/v1/vcons` for vcon.store, `/vcon/external-ingress?ingress_list=sipnab` for a conserver, as measured on 2026-10-07.
  - Effect: it supplies the header for a bare key: `Authorization: Bearer <key>` or `x-conserver-api-token: <key>`.
  - Effect: an explicit URL path or a full header line overrides each; `generic`, the default, supplies nothing, as before.
  - Effect: `docs/vcon.md` shows how to chain two forwarders to deliver to two stores.
- **The forwarder's credential from the environment.**
  - Effect: `SIPNAB_VCON_FORWARD_AUTH` holds what the auth file holds; so does `--vcon-forward-auth`, whose value the process list shows.
  - Limit: sipnab refuses it when empty, and beside `--vcon-forward-auth-file` or `[vcon_forward] auth_file`.
  - Effect: `--help` does not show its value, and sipnab removes it, and the file's value, from every log line, failure record and stop reason.
- **The forwarder's fixed numbers are settings.**
  - Effect: `--vcon-forward-backoff-first` (default 2 s) and `--vcon-forward-backoff-cap` (default 300 s) space the retries; they refuse 0 and a first delay longer than the cap.
  - Effect: `--vcon-forward-max-response-head` (default 65536 bytes) and `--vcon-forward-max-error-body` (default 8192 bytes) bound what sipnab reads of a store's answer and keeps of a refusal, and refuse 0.
  - Effect: the defaults are the former constants.

### Changed

- **sipnab refuses values that did nothing, or did the wrong thing, at startup.**
  - Effect: a command line or config file that used one of these values now stops with an error naming the flag or key.
  - Was: `--kill-ua ""` matched every User-Agent, so every caller counted as a scanner, which on a live capture armed the kill response.
  - Effect: sipnab refuses an empty or invalid `--kill-ua` pattern.
  - Was: `--alert` with an unknown channel and an unreadable `--names` file drew a warning, and sipnab skipped an unreadable `[names] hosts_file` without one.
  - Was: a fraud destination the dial plan never labels, such as `US`, passed and matched nothing, on both surfaces; the plan labels `NANP`, `USA`, `XX`.
- **Numeric flags refuse zero, negative, non-finite and out-of-range values.**
  - Was: `--pdd-threshold`, `--ack-timeout`, `--no-final-response-timeout`, `--duration-asymmetry-pct`, `--duration-asymmetry-secs` and `--late-media-ms` accepted 0, negative, NaN and infinite values, and percentages over 100; their keys refuse those values.
  - Was: `--mcp-max-rows`, `--max-streams` and `--max-reassembly` accepted 0; `--cores 0` ran as `--cores 1`.
  - Was: `--count 0` read no packet and `--limitlen 0` parsed no byte, each exiting 0.
  - Was: `--duration 0` (also `0s`, `0m`, `0h`) stopped a live capture before its first packet and exited 0.
  - Was: MOS boundaries above 5 and loss boundaries above 100 passed; a negative or non-finite declared one-way delay left the MOS calculation without a message.
- **Config keys refuse values that sipnab accepted, clamped or dropped.**
  - Was: `[display] color` accepted any value and ran as `auto`.
  - Was: `[limits] api_rate_limit_per_peer` above 4,294,967,295 became that value; the `--api-rate-limit-per-peer` flag refuses it.
  - Was: `[journal] dir`, `[tfps] ctl`, `[tfps] db`, `[hep] tls_*` and `[crash] report_dir` passed when empty.
  - Was: invalid `[theme]` and `[keybindings]` values, `[display] from_to`, `[display] visible_columns` and `[names.manual]` entries dropped out with a warning the TUI screen hid.

### Fixed

- **`-E` times each message by the HEP packet's own timestamp.**
  - Was: it kept the HEP datagram's sniff time, so a 60 s call relayed or replayed as HEP showed as seven messages in the same millisecond.
  - Effect: `-E` and `--hep-listen`, which already used the HEP timestamp, follow one rule.
  - Limit: the retest also showed that a HEP port with no listener loses messages; see `[capture]` in the configuration reference.
  - Credit: Found from Giovanni Maruzzelli's ([@gmaruzz](https://github.com/gmaruzz)) retest of the loopback HEP setup in [#343](https://github.com/NormB/sipnab/issues/343).
- **Refusals name the setting the user wrote.**
  - Was: sipnab refused quality band flags naming `[quality]` keys, `--business-hours` naming `[security] business_hours`, and `[capture] portrange` naming `--portrange`.
  - Was: sipnab refused an empty `--hep-auth` or `--metrics-auth` naming the `--*-file` flag, and `--uprobe-tls` naming a flag nobody gave.
  - Was: refusals of `-I`, `--input-name`, `--bpf-file`, `--alert`, `--uprobe-library` and `[filter] expression` did not name the setting at all.
  - Effect: a malformed `--ws-portrange` exits 2, as `--portrange` does, instead of 1.
  - Effect: the `exec_queue_depth` refusal message no longer contains runs of spaces.
- **`--vcon-forward-once --help` and the man page name exit `3`.**
  - Was: a `401` or `403` from the store already produced that exit.
  - Effect: the man page describes `--vcon-forward-kind`, `--vcon-forward-auth`, `SIPNAB_VCON_FORWARD_AUTH`, the back-off and size flags, `[vcon_forward]` and every forwarder exit status.
- **The command reference and configuration reference state the range each setting accepts.**
  - Effect: this covers every value listed under Changed above.
- **Captures read through MCP and REST apply the run's options.**
  - Was: MCP `open_capture`, MCP `compare_captures` and REST `GET /v1/captures/compare` read capture files with the pipeline defaults.
  - Was: `-E` / `--hep-parse` (and `[capture] hep_parse`) did not apply there, so a HEP copy that `-I file -E` decoded showed no SIP through a server.
  - Effect: the servers, and MCP `find_in_captures`, read every capture file with the run's `--hep-parse`, `--no-rtp`, `--no-dialog`, `--rtpproxy-control` and `--quiet-bad-parse`.
  - Limit: a file opened through a server still reads SIP on every port, as the TUI's own file open does; `--portrange` does not apply there.

## [0.5.205] - 2026-10-07

### Added

- **`sipnab --vcon-forward <SPOOL_DIR>` delivers a vCon spool to a store.**
  - Effect: it POSTs each container in an `--export-vcon-dir` spool to `--vcon-forward-url`, byte for byte, with one header read from `--vcon-forward-auth-file` (`Header-Name: value`).
  - Limit: it is a separate process that sipnab refuses beside any capture flag, so the capture process still makes no outbound connection.
  - Effect: a `2xx` moves the container to `--vcon-forward-done`; another `4xx` moves it to `--vcon-forward-failed` beside a `<name>.error.json` record.
  - Effect: a `5xx`, timeout or refused connection leaves it for a retry after 2 s, doubling to 5 minutes, without holding up the rest.
  - Effect: `--vcon-forward-once` makes one pass and exits `0` only when it delivered everything; otherwise it polls until SIGTERM and sends nothing after it.
- **The forwarder stops on `401` or `403`, and never logs the auth value.**
  - Effect: a `401` or `403` refuses the credentials or the client for every container, so the forwarder sends nothing more, moves no file and exits `3`.
  - Effect: it logs the status and the first 200 bytes of the answer, which includes a Cloudflare front's `error code: 1010`.
  - Effect: the auth value never appears in a log line, an error or a record, even when a store echoes it back.
  - Limit: sipnab refuses the auth file when other users can read it; the archive password file already followed that rule.
  - Effect: with `--vcon-forward-replace-url`, sipnab sends a `409` container there by PUT with its uuid; a container sipnab rewrites under the same name goes again.
- **The forwarder's requests use HTTPS with the host's CA bundle or `--vcon-forward-ca`.**
  - Effect: each request carries `Content-Type: application/json` and `User-Agent: sipnab/<version>`.
  - Limit: sipnab reports a `2xx` as delivered, never as stored.
- **sipnab.com publishes the contributor guide and the `contrib/` index.**
  - Effect: `/docs/contributing/` comes from `CONTRIBUTING.md` and `/docs/contrib/` from `contrib/README.md`; both are in the docs navigation, `llms.txt` and `llms-full.txt`.
  - Effect: the guide's private-identity examples are fictional (`buildbox-7`, `sbc-east-2`, `192.0.2.40`); before, they were lab names.
  - Effect: the `contrib/README.md` link to the MCP walkthrough points at `docs/mcp-deploy.md`, a page renamed earlier.
- **The call report and the vCon carry MOS.**
  - Effect: the call report's text gains `mos=<x> R=<r>` per stream, or `mos=unknown (<grounding>)` when the MOS rests on no published or declared impairment value.
  - Effect: the Markdown report gains `MOS` and `MOS_CQEW` columns.
  - Effect: a vCon's analysis body gains `media_quality`: MOS, R-factor, grounding and the AMR-WB wideband score per stream, without addresses; a dialog with no media omits it.
  - Effect: `--json-dialogs`, `GET /v1/streams/{id}` and the exec hooks' `SIPNAB_STREAM_JSON` gain `mos`, `r_factor`, `mos_grounded`, `mos_grounding`, `mos_note` and the wideband fields.
  - Effect: the `media_quality` key is additive; every surface takes the figures from the projection `GET /v1/streams` serializes, so none can disagree.
- **MCP `render_ladder` with `format: "mermaid"` annotates the diagram.**
  - Effect: each arrow carries its offset from the first message, `PDD <n>ms` on the first 180, the SDP change against the call's previous SDP, and `retransmission`.
  - Effect: the SDP change reads `+G722`, `−PCMU`, `HOLD` or `UNHOLD`, by the TUI ladder's own rule.
  - Effect: IPv6 endpoints carry brackets, and the browser analyzer's export draws the same rows.
- **sipnab counts retried rtpproxy commands.**
  - Effect: a retry shows in a capture as the same cookie sent twice; the proxy did not hear an answer in time.
  - Effect: MCP `reconcile_orphans` gains `relay_control`, one row per control socket read with `--rtpproxy-control`, giving `commands`, `retried_commands` and `retried_after_answer`.
  - Effect: `retried_after_answer` counts retries sent after the relay's answer was on the wire; for those, the answer went missing or came late on its way back.
  - Effect: a headless run warns with the same counts at the end.
  - Limit: the counts are per capture, so re-reading a capture does not turn every command into a retry.

### Changed

- **The README links every guide the home page's voice-stack tiles do.**
  - Effect: a new "Add it to your voice stack" section mirrors the six tiles and their 19 guides.
  - Effect: the tiles are SIP proxy, Call records, Attack blocking, Media relay, Call history and Metrics.
  - Effect: the vCon bullet says which builds carry `--vcon-forward`.
- **Two library signatures change (the library API is unstable).**
  - Effect: `PcapWriter::with_provenance(path, link_type, PcapWriterOptions)`.
  - Effect: `build_hep_v3_hmac(endpoint, timestamp, protocol, capture_id, &HepHmacSigning { key, token_ts, nonce }, payload)`.
- **The README agrees with the home page and the code again.**
  - Was: the hero image's description named a REGISTER and a re-INVITE the image does not show.
  - Was: two sentences called features shipped in 0.5.197 and 0.5.203 unreleased.
  - Was: the MCP paragraph said every tool only reads out of the box; 13 write, each gated as `docs/mcp-protocol.md` describes.
  - Was: it described `--srtp-keys` as SDES keys; it is a master-keys file, and SDES keys come from the SDP.
  - Effect: seven home page capabilities the README left out are now in it.

### Fixed

- **The SIP parser no longer stores the header before an over-long last line twice.**
  - Was: this happened when that line had no CRLF after it.
- **The call-flow ladder draws IPv6 messages between their own columns.**
  - Was: it matched IPv6 endpoints against the bracketed participant labels with an unbracketed address.
  - Was: the ladder drew every IPv6 message from the first column to the second, whichever way it went.
  - Effect: it matches columns on the address and port.
- **A redacted vCon export no longer carries an empty `recording` Dialog Object.**
  - Was: `--redact` with `--retain-audio` typed the Dialog Object `recording`, then redaction deleted the body, leaving `parties`, no content and a caveat that the media was inline.
  - Effect: a redacted export leaves out the audio; its Dialog Object has no `type`, or `incomplete` with the disposition when the capture holds a final failure.
  - Effect: `capture_completeness.media` says `withheld-by-redaction`, and the note says the export, not the call, carries no audio.
- **A vCon container is never given a dot-prefixed name.**
  - Was: a Call-ID starting with a dot produced a container named like sipnab's own staging file, which every spool reader skips, so it was never forwarded.
  - Effect: a leading dot becomes `_`.

## [0.5.204] - 2026-10-06

### Added

- **Every yes/no setting now has a flag for each direction.**
  - Was: a config file could set one, and `--no-config` was then the only way to override it for a run.
  - Effect: `--no-hep-parse`, `--no-delta-time`, `--no-fraud-detect`, `--no-kill-scanner`, `--no-reverse-dns` and `--no-resolve` turn off a feature the file turned on.
  - Effect: `--rtp` (against `[capture] no_rtp`) and `--priv-drop` (against `[privilege] no_priv_drop`) turn back on a feature the file turned off.
  - Effect: the last of a pair typed wins.
  - Limit: `--no-resolve` turns name display off whatever else would turn it on, `--names` files and `[names.manual]` included.
- **A pattern or file name given as capture filter names what to type.**
  - Was: `sipnab -I call.pcap INVITE`, as `sngrep` and `sipgrep` take it, failed with libpcap's own syntax error.
  - Effect: it now says to use `-e '<pattern>'`; sipnab takes only the filter and matches SIP text with `-e`.
  - Effect: sipnab refuses `sipnab call.pcap`, which sngrep accepts, before any capture opens, naming the `sipnab -I call.pcap` it meant.

### Fixed

- **MCP `rtp_stats` carries an AMR-WB stream's wideband score.**
  - Was: REST (`GET /v1/streams`) and the TUI's `MOS_CQEW` row carried the G.107.1 `MOS_CQEW`, and `docs/mos-and-codecs.md` said MCP did too.
  - Was: `rtp_stats` carried only the narrowband `mos`, the figure the wideband score exists to correct.
  - Effect: it adds `mos_wideband`, `mos_wideband_context` and `mos_wideband_unavailable`, from the same projection REST serializes.
- **A closed stderr no longer crashes a finished run with exit 101.**
  - Was: `sipnab -N -I call.pcap 2>&1 | head -1` closes the pipe after one line, and the next failed stderr write panicked.
  - Was: the panic hook then exited 101 and wrote a crash report.
  - Effect: sipnab drops a failed stderr write, and the run exits with the code it would have had: 0 for that command.

### Security

- **The TypeScript MCP client example pins `@modelcontextprotocol/sdk` 1.32.1, past CVE-2026-104850 (GHSA-6qxp-vccf-f47h).**
  - Was: `clients/typescript` pinned 1.30.1; versions 1.12.0 to 1.30.x let an MCP server choose the authorization server the OAuth client of the SDK sends credentials to.
  - Limit: 1.31.0 fixed it; the example does not use OAuth, and sipnab itself has no `npm` dependency in its binary.
- **Legacy `%from`-style exec placeholders now reach the hook as one quoted word (CWE-78).**
  - Was: `--on-dialog-exec` and `--on-quality-exec` rewrote `%from` to an unquoted `$SIPNAB_FROM`; `--alert-exec` did the same for `%src`, `%rule` and `%detail`.
  - Was: `sh -c` split a captured value on its spaces and expanded `*` in it, so a crafted SIP header could add or replace hook arguments.
  - Effect: each placeholder becomes `"${SIPNAB_FROM}"` outside quotes, `${SIPNAB_FROM}` inside double quotes, and `'"${SIPNAB_FROM}"'` inside single quotes.
  - Effect: `%from_x` expands the From value followed by `_x`, not an unset `SIPNAB_FROM_x`; inside single quotes the old rewrite left the literal `$SIPNAB_FROM`.
  - Limit: templates that use `$SIPNAB_*` directly work as before.

### Changed

- **Rust 1.99.0 replaces 1.98.1 as the pinned toolchain.**
  - Do: building from source now needs Rust 1.99+; `rust-version` is 1.99 in the four crates that state it.
  - Effect: both Dockerfiles build on `rust:1.99-slim-trixie`, and the gnu release builds on a `rust:1-bookworm` digest whose rustc is 1.99.0.

## [0.5.203] - 2026-10-05

### Added

- **MCP over HTTP and the metrics endpoint serve HTTPS themselves.**
  - Do: give `--mcp-tls-cert` / `--mcp-tls-key` or `--metrics-tls-cert` / `--metrics-tls-key` a PEM certificate chain and private key, as `--api-tls-cert` / `--api-tls-key` already take.
  - Effect: the port then speaks HTTPS only, TLS 1.2 and 1.3; the bearer token or Basic credential stays the same.
  - Limit: startup refuses half a pair, an unreadable file, a file lacking certificate or key, a key others can read, or a mismatched key.
  - Effect: MCP shares the REST API's accept loop: a 10-second handshake timeout and 256 handshakes at once.
  - Docs: [MCP TLS](docs/mcp-deploy.md#mcp-tls), [Metrics TLS](docs/prometheus-metrics.md#metrics-tls).
- **`--hep-tls-extra-ca` trusts a CA in addition to the host's bundle.**
  - Effect: it adds a private collector's issuer while the public roots still count; `--hep-tls-ca` still REPLACES the trust store.
  - Limit: the two flags exclude each other, and on a host with no CA bundle startup refuses the new flag and names `--hep-tls-ca`.
- **Every TLS flag has a `sipnab.toml` key.**
  - Effect: `[api]`, `[mcp]` and `[metrics]` take `tls_cert` and `tls_key`; a new `[hep]` section takes `tls_ca`, `tls_extra_ca`, `tls_cert` and `tls_key`.
  - Effect: each flag replaces its own key, so a certificate on the command line and its key in the file make a pair.
  - Limit: the HEP sender's trust is one setting: a `--hep-tls-ca` or `--hep-tls-extra-ca` flag replaces both trust keys.

### Fixed

- **`-E` / `[capture] hep_parse` works in the TUI and under `--cores`.**
  - Was: the TUI showed no dialogs for a proxy's HEP copy sniffed on `lo` (`-d lo -E "udp dst port 9063"`).
  - Was: `-N` decoded the same traffic in full.
  - Was: `-I file --cores N -E` reported no calls.
  - Effect: sipnab unwraps HEP headless, under `--cores`, in the TUI's capture thread and in a capture opened or re-scanned inside the TUI.
  - Credit: Reported by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)).
- **A `--hep-send` run whose sender cannot start now fails with exit 2.**
  - Was: an unreachable or untrusted collector, or a name that does not resolve, went to the log while the run went on and exited 0.
  - Was: `sipnab -N -I capture.pcap --hep-send collector.example.com:9060 && echo forwarded` reported success with nothing sent.
  - Effect: `--metrics` and `--api` already refused the same way.

### Changed

- **The home page groups TFPS with fail2ban and gives rtpproxy its own map item.**
  - Effect: TFPS and fail2ban share the "Attack blocking" tile, as rtpengine and rtpproxy share "Media relay".
  - Effect: the system map's rtpproxy entry links to its own guide with `--rtpproxy-control`.
- **The TLS pairing rules run after sipnab reads the config file.**
  - Effect: half a certificate/key pair, from flags or file, stops the run with exit 2, naming the flag and key of the missing half.
  - Effect: the check covers every listener's keys, whether or not the run starts it, and `--hep-listen-transport tls` with no certificate or key.
  - Effect: `--hep-tls-cert` and `--hep-tls-key` no longer require each other on the command line, since the other half may be in `[hep]`.
  - Do: each now requires `--hep-listen-transport`.
- **The port-based BPF filter warning is not printed for a loopback capture.**
  - Was: the warning that a port filter misses SIP inside VLAN, QinQ, PPPoE or MPLS also appeared for loopback (`lo`, `lo0`).
  - Effect: loopback carries none of those; any other interface, `any`, or a mix keeps the warning.
  - Docs: [A live capture that sees nothing](docs/troubleshooting.md#a-live-capture-that-sees-nothing).
  - Credit: Reported by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)).
- **The `metrics` feature depends on `rustls`, for the metrics endpoint's HTTPS.**
  - Effect: `metrics` is a default feature, so a default build now compiles rustls and ring.
- **Dependencies move to their latest compatible releases.**
  - Effect: `rmcp` 3.5.0, `tokio-rustls` 0.26.6, `smallvec` 1.16.2 and the `wasm-bindgen` family 0.2.129.
  - Effect: osv.dev lists no advisory against any of the new versions.

## [0.5.202] - 2026-10-03

### Added

- **The homepage shows how sipnab fits together.**
  - Effect: a map above the terminal animation lays out what sipnab reads: a live interface, capture files, HEP, encrypted SIP, tunnels and media relays.
  - Effect: it lays out the four stages sipnab works through (unwrap, parse, track, judge) and what sipnab can act on: alerts, fail2ban, TFPS bans.
  - Effect: it lays out where you read the answer: the terminal UI, script output, the REST API, MCP, Prometheus, HEP to Homer and vCon.
  - Effect: each item links to its guide and names the flag that turns it on; the map is plain HTML, readable with scripting off.
- **sipnab honors `$XDG_CONFIG_HOME`.**
  - Effect: the per-user config file is `$XDG_CONFIG_HOME/sipnab/sipnab.toml`, and saves from the terminal UI follow it too.
  - Limit: it is `~/.config/sipnab/sipnab.toml` only when that variable is unset, empty or not an absolute path, as the XDG Base Directory specification says.
- **sipnab says when it ignores a config file.**
  - Was: sipnab reads only the first config file it finds, so a setting in `~/.sipnabrc` did nothing while `~/.config/sipnab/sipnab.toml` existed.
  - Effect: when more than one default location holds a file, sipnab names the one it read and the ones it did not.
  - Effect: it does so on stderr, in `--dump-config` (`# Also present and NOT read:`) and on the status line when the terminal UI opens.

### Changed

- **A misspelled `[media] listening_context` stops the run.**
  - Was: sipnab ignored any value but `"monotic"` and `"diotic"`, and `"monotic"` stayed in force without a word.
  - Effect: startup refuses such a value with an error naming the key; case and surrounding spaces do not matter.

### Fixed

- **Saving from the terminal UI no longer hides your `~/.sipnabrc`.**
  - Was: the F10 column selector's `s` and name edits under `[names] persist_to_config` always wrote `~/.config/sipnab/sipnab.toml`.
  - Was: that file comes first in the search order, so later runs ignored `~/.sipnabrc`; under `--config` or `$SIPNAB_CONFIG` the save went to an unread file.
  - Effect: both saves write the file the run loaded, keeping its comments and other settings; with no file loaded they create the user config file.
  - Limit: when the settings came from `/etc/sipnab/sipnab.toml`, sipnab refuses the save and says why on the status line.
- **The CLI and config references say which flag and which key set the same thing.**
  - Was: 36 flag rows of the CLI reference lacked their `Config: [section] key` note, among them `--limit` (`[limits] dialog_limit`) and `--no-promisc` (`[capture] promisc`).
  - Was: 28 key rows of the config reference never named their flag, and `[media] listening_context` had no row at all.
  - Effect: each key row says whether its flag overrides it, also turns it on, adds to it or forces it off.
  - Docs: [CLI reference](https://sipnab.com/docs/cli/), [config reference](https://sipnab.com/docs/config/).

## [0.5.201] - 2026-10-02

### Added

- **`[capture] hep_parse` and `[capture] bpf_filter` config keys.**
  - Effect: `hep_parse = true` does what `-E` does, so a bare `sipnab` reads a proxy's HEP mirror on `lo`.
  - Effect: `bpf_filter` is the capture filter the trailing positional argument sets; that argument or `--bpf-file` replaces it.
  - Effect: sipnab says on stderr when it reads a capture file through a config filter, so a filtered file does not read as empty.
  - Credit: Requested by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#343](https://github.com/NormB/sipnab/issues/343).

### Fixed

- **The rtpengine guides say what a real call through rtpengine shows.**
  - Effect: every block of [Add rtpengine to your voice stack](https://sipnab.com/docs/rtpengine-relay/) and [Let sipnab name rtpengine's media](https://sipnab.com/docs/rtpengine-sipnab/) ran again on clean Debian 13 and Ubuntu 24.04.
  - Was: the guide said step 4's capture ends with `No SIP traffic found`; it ends with `No SIP signaling found`.
  - Effect: the four streams of step 3 are two PCMA and two PCMU, as rtpengine converts between codecs for SIPp's PCMU-only callee.
  - Effect: with nothing listening at the `homer` address, rtpengine logs `Write error to Homer` for each call, not only `Connection error from Homer`.
  - Was: the [rtpengine reference](https://sipnab.com/docs/rtpengine/) restarted a unit named `rtpengine`; a relay packaged from rtpengine's source tree has `ngcp-rtpengine-daemon`.

## [0.5.200] - 2026-10-01

### Changed

- **The OpenSIPS and Kamailio guides' test calls now carry audio.**
  - Was: they used SIPp's `uac` scenario, which sends SDP and no RTP, so sipnab never had media to show.
  - Effect: the calls play SIPp's G.711 sample (`uac_pcap`) to a callee that echoes it; the guides ran again on Debian 13 and Ubuntu 24.04.
  - Effect: the sipnab pages show four RTP streams, quote each proxy's actual `100`, not `100 Trying`, and quote sipnab's `No SIP signaling found` message.
  - Limit: with both proxies on one machine, both calls' audio comes from the same ports with the same SSRC and shows as one stream per direction.
  - Docs: [Watch a call through OpenSIPS](docs/opensips-sipnab.md#watch-a-call-through-opensips), [Watch a call through Kamailio](docs/kamailio-sipnab.md#watch-a-call-through-kamailio).

### Fixed

- **The shipped fail2ban jail bans on Debian 13 and Ubuntu 24.04.**
  - Was: on Debian 13 its `iptables-allports` action failed with `returned 127`, for want of `iptables`, and the scanner's traffic still got through.
  - Was: on Ubuntu 24.04 the jail named no `backend`, so it read the journal and never `/var/log/sipnab.log`.
  - Effect: `contrib/fail2ban/sipnab-jail.conf` sets `backend = auto`, bans with `nftables[type=allports]` on UDP and TCP, and shows the iptables action in a comment.
  - Effect: it bans after 5 detections within `findtime`, not 1; the cookbook's [scanner jail](docs/examples.md#detect-sip-scanners-and-auto-block-via-fail2ban) bans with nftables too.
  - Docs: [Install sipnab's filter and jail](docs/fail2ban-sipnab.md#install-sipnabs-filter-and-jail), [Ban with iptables instead of nftables](docs/fail2ban-sipnab.md#ban-with-iptables-instead-of-nftables).

## [0.5.199] - 2026-10-01

### Added

- **Two voice-stack guides for fail2ban.**
  - Effect: [Ban SIP scanners with fail2ban](docs/fail2ban.md) has OpenSIPS log scanners and wrong passwords for fail2ban to ban with nftables, without sipnab.
  - Effect: meanwhile a phone keeps registering and calling.
  - Effect: [Feed fail2ban from sipnab](docs/fail2ban-sipnab.md) runs sipnab's scanner and registration-flood detectors as a service, banned through `contrib/fail2ban`'s filter and jail.
  - Effect: it says `--kill-scanner` sends a scanner a `200 OK` from the SIP server's address, and every block ran on clean Debian 13 and Ubuntu 24.04.
  - Limit: the page says the contrib jail as shipped bans nobody on either system tested; its `.local` override fixes both.

### Security

- **Release tags carry a signature, and the project refuses an unsigned tag.**
  - Effect: every `v*` tag is an annotated tag and carries a good SSH signature from a key in `.github/allowed_signers`.
  - Was: tags v0.5.176 to v0.5.197 went out unsigned, because `tag.gpgSign` was not set.
  - Effect: the maintainer re-signed every existing `v*` tag; each points at the same commit as before.
  - Docs: [Hooks](docs/internals/build-ci-release.md#hooks).

## [0.5.198] - 2026-09-30

### Added

- **Two voice-stack guides for rtpproxy.**
  - Effect: [Add rtpproxy to your voice stack](docs/rtpproxy-relay.md) installs rtpproxy 3.2.0 from the project's own packages, with no sipnab.
  - Effect: OpenSIPS or Kamailio anchors every call's media on it, and rtpproxy's own counters show a test call's audio relayed.
  - Effect: [Let sipnab name rtpproxy's media](docs/rtpproxy-sipnab.md) names the relay's media from its control traffic with `--rtpproxy-control`.
  - Effect: that works beside the SIP proxy and on the relay's own machine, where no SIP passes; the home page's media relay tile links both.
  - Effect: every command ran as written on clean Debian 13 and Ubuntu 24.04; the own-machine case ran on two machines.
- **The Linux release binary is reproducible.**
  - Effect: building a release's tag with the same toolchain gives the same bytes as the published `sipnab` binary.
  - Was: the embedded eBPF programs carried the build directory and `$CARGO_HOME`, and the build used that day's `nightly`.
  - Effect: the build now remaps the paths and pins the eBPF nightly to a date.
  - Docs: [Rebuild a release and compare it](docs/install.md#rebuild-a-release-and-compare-it).
- **The install page says how to upgrade.**
  - Effect: it gives the upgrade command for the install script, tarball, `.deb`, `.rpm` (`rpm -U`), Homebrew, cargo, source and Docker.
  - Effect: it says what survives an upgrade, and when to rerun `--setup-caps` or restart the service.
  - Docs: [Upgrade sipnab](docs/install.md#upgrade-sipnab).
- **An assurance case.**
  - Effect: it argues, with code citations, how sipnab applies each secure-design principle, and answers each entry of the 2025 CWE Top 25.
  - Effect: it names the gaps it found.
  - Docs: [docs/assurance-case.md](docs/assurance-case.md).
- **Code review requirements.**
  - Effect: they say who reviews, how, what the review checks, and what a change needs before it merges.
  - Docs: [Code review](CONTRIBUTING.md#code-review).

### Security

- **sipnab opens the raw `--kill-scanner` send sockets close-on-exec.**
  - Was: sipnab opens them with `CAP_NET_RAW` and holds them until the scanner-kill worker starts; any program started meanwhile inherited one.
  - Effect: they are now closed at exec, and the worker still gets its copies.
  - Effect: the capturing process logs `scanner-kill: this process closed its copies of the send descriptors handed to worker process <pid>`.
  - Effect: that line names each socket by inode.
- **The REST API refuses a web page's DNS rebinding (CWE-352).**
  - Was: a page at `http://evil.example:8080/` could point its name at `127.0.0.1` and read `/v1/dialogs` or flip `POST /v1/persistence`.
  - Effect: the API checks `Host` first: `localhost`, `127.0.0.1`, `::1` and the bound address pass, any IP on a `0.0.0.0` or `::` bind.
  - Effect: names added with `--api-allowed-host` or `[api] allowed_hosts` pass; others get `403` naming the host and flag; no `Host` gets `400`; `*` disables it.
  - Do: a deployment reached by a DNS name adds it with `--api-allowed-host`, or has the reverse proxy send `Host: 127.0.0.1`.
  - Docs: [Which `Host` names the API answers](docs/rest-api.md#which-host-names-the-api-answers).
- **The MCP HTTP transport uses the same `Host` rule.**
  - Effect: it also accepts the bound address (any IP address on a wildcard bind), in place of rmcp's built-in check.
  - Effect: it refuses a bad `Host` before the bearer check, so a rebound page learns nothing about the credential it lacks.
  - Effect: the `403` body names the host and `--mcp-allowed-host`.
  - Docs: [Stop a browser reaching your server](docs/mcp-deploy.md#stop-a-browser-reaching-your-server---mcp-allowed-host).
- **Two-factor authentication is mandatory for write access and the project's credentials.**
  - Effect: it uses an authenticator app or a security key; SMS is not accepted.
  - Docs: [Getting commit access](MAINTAINERS.md#getting-commit-access), linked from [SECURITY.md](SECURITY.md).

### Fixed

- **The Homebrew install command names the tap.**
  - Was: [docs/install.md](docs/install.md) read `brew install sipnab`, but the formula lives in the tap.
  - Effect: it is now `brew install NormB/tap/sipnab`.
- **`THIRD-PARTY-NOTICES.md` records three vendored items.**
  - Effect: the Mermaid script, the Scalar script and the vCon schema copy, each with its version, source, license and hash.

## [0.5.197] - 2026-09-30

### Added

- **MCP tool bundles: load only the tools a client needs.**
  - Effect: `--mcp-tools` takes a comma-separated list of bundles, single tool names and your own bundles from `[mcp.bundles]`.
  - Effect: the bundles are `core`, `signaling`, `captures`, `security`, `media`, `relay`, `tfps`, `server`, `vcon` and `tls`; `full` stays the default.
  - Effect: `[mcp] tools` sets the list in the config file, and the flag replaces it; the handshake names what loaded and what did not.
  - Limit: an unknown or empty name refuses the run, exit 2, and the error lists the valid bundles.
  - Docs: [Choosing which tools load](docs/mcp-tools.md#choosing-which-tools-load).
- **`max_capture_sources` sets how many capture sources sipnab remembers by name.**
  - Effect: each input file, device, HEP sender and traced process takes a slot, which the `--json` `frame` field uses to point back at its bytes.
  - Do: set it with `--max-capture-sources N` or `[limits] max_capture_sources`; default 65536, floor 1.
  - Limit: startup refuses, exit 2, when it cannot hold the inputs plus `max_tracked_peers` HEP senders; past it, a new source's packets carry no frame pointer.
  - Effect: `/metrics`, `runtime_stats`, `GET /v1/runtime` and MCP `capture_health` show the table's size and refusals.
  - Docs: [`[limits]`](docs/config-reference.md#limits).

### Changed

- **Breaking: MCP output schemas are off by default.**
  - Effect: `tools/list` no longer carries each tool's `outputSchema`; what every tool costs a client fell from 181,691 bytes to 78,920 (measured on 0.5.196).
  - Effect: MCP makes output schemas optional, and every response still carries the same JSON as text and as `structuredContent`.
  - Do: a client that validates responses against the declared shape sets `--mcp-output-schemas` or `[mcp] output_schemas = true`.
- **`--pcap-export-mode decrypted` works.**
  - Was: it has exited 2 since 0.5.181, the release that made it refuse because it embedded TLS keys while the docs promised plaintext.
  - Effect: it writes plaintext and no key material: SIP from TLS and WSS as one TCP frame per message, SRTP as RTP without the tag.
  - Effect: rebuilt frames keep the captured addresses, ports and times, and wait up to 5 s for a late decryption; PCAP-NG exports name their source.
  - Limit: the TUI's live `-O` rewrites SRTP only, as the TUI does not decrypt TLS; a stop discards frames still waiting.
  - Docs: [Write the decrypted call to a file](docs/tls-capture.md#write-the-decrypted-call-to-a-file).

### Fixed

- **An output file sipnab cannot create now says why.**
  - Was: `-O`, a `--split` file created mid-run and a TUI pcap or WAV save reported only `Failed to create output file '<path>'`.
  - Effect: the operating system's reason (`Permission denied`, `No such file or directory`) now follows the path.
  - Effect: after a privilege drop the `Permission denied` line names the user and three ways out: a writable directory, `--user` or `--no-priv-drop`.
  - Was: run as root, sipnab creates output files as `nobody` after the drop, so a `root:root` `0755` directory refused them silently.
  - Docs: [An output file sipnab cannot create](docs/troubleshooting.md#an-output-file-sipnab-cannot-create).
- **The media tools now find a call on a media-relay host.**
  - Was: `rtp_stats`, `media_diagnostics`, `explain_attribution`, `export_audio` and `GET /v1/dialogs/{call_id}/audio` found no call where no SIP passes.
  - Effect: they answer from the streams; MCP adds `dialog_seen: false` and `dialog_absent`, and REST a `Sipnab-Dialog-Seen` header.
  - Limit: sipnab refuses a Call-ID no dialog or stream carries with `no SIP dialog and no RTP stream associated with call_id 'no-such-call@192.0.2.1' in this capture`.
  - Limit: the SIP-only tools still need the dialog.
  - Docs: [`rtp_stats`](docs/mcp-tools-core.md#rtp_stats).
- **A HEP listener or uprobe capture no longer grows memory with every packet.**
  - Was: each packet's source label (`capture_id@address`, `uprobe:comm/pid`) went into the table again, so the table grew with the packet count.
  - Effect: sipnab stores each name once, and `max_capture_sources` bounds the table.
- **A build in a git worktree no longer rebuilds everything every time.**
  - Was: the build script watched `.git` paths that do not exist in a linked worktree, so every cargo command rebuilt sipnab and its tests.
  - Effect: it follows `.git` to the worktree's own and the shared git directory, and watches only files that exist.
  - Effect: this also fixes a clone that has never packed its refs.

## [0.5.196] - 2026-09-29

### Added

- **sipnab records the actions it takes on other systems, and can undo them.**
  - Effect: every ban and unban it asks TFPS for goes to an actions journal, the action before sipnab asks TFPS and the outcome after.
  - Effect: after a restart or crash it knows its own bans, settles what was in flight with TFPS before acting, and keeps rate-limit spend.
  - Do: the journal is `/var/lib/sipnab/journal` by default, or set `--journal-dir` / [`[journal] dir`](docs/config-reference.md#journal); the packaged unit gains `StateDirectory=sipnab`.
  - Effect: `--journal-show` prints it; `--revert-actions all` or `<id>`, `POST /v1/actions/revert` and MCP `actions_revert` lift sipnab's bans, even with actions off.
  - Effect: once a minute sipnab checks its bans against TFPS, which forgets manual bans on restart, and stops counting a dropped one.
- **Rules and rate limits on every action.**
  - Effect: sipnab never bans `0.0.0.0`, broadcast, loopback or multicast addresses.
  - Effect: every ban expires: an hour unless the caller says otherwise, 7 days at most.
  - Limit: at most 10 actions a minute for the server, 5 for one caller, one per address a minute; no setting turns them off.
  - Effect: a refusal says when to retry (`429` with `Retry-After` over REST), and `[action_limits]` changes the limits.
  - Docs: [`[action_limits]`](docs/config-reference.md#action_limits).
- **`--allow-action TARGET:SURFACE` and `[actions]` enable an action per target and surface.**
  - Effect: `--token-scope actions` mints the only token that may act.
- **`--rtpproxy-control ADDR:PORT` names the calls rtpproxy's media belongs to.**
  - Was: sipnab decoded rtpproxy's control protocol but nothing used it, so sipnab reported media rtpproxy relayed as orphaned.
  - Effect: sipnab reads the proxy's commands and rtpproxy's replies on that socket, pairs them, and names each relayed stream's call.
  - Effect: the names appear in the report, the TUI (a capture opened inside it included) and under `--cores`.
  - Limit: it is passive, as rtpproxy has no command that lists its sessions; recording streams are never named as a call's media.
  - Docs: [Let sipnab name rtpproxy's media](docs/rtpproxy-sipnab.md).

### Changed

- **Breaking: sipnab changes no system outside itself unless you enable it.**
  - Was: `POST /v1/tfps/ban` and `/unban` and the MCP `tfps_ban` and `tfps_unban` tools ran `tfps_ctl` for any credential that could read.
  - Effect: they refuse unless the server runs with `--allow-action tfps:rest` (or `tfps:mcp`) and the caller's token has `--token-scope actions`.
  - Effect: a `full` token or a static `--api-key` reads everything and acts on nothing.
  - Limit: with an action enabled, sipnab refuses to start without a journal directory it can use.
- **Breaking: ban and unban answer with the action, not TFPS's raw reply.**
  - Effect: the answer is `{"id", "applied", "refused"}`, where `id` names the action in the journal.
  - Limit: an unban lifts only a ban sipnab placed and still holds; otherwise `409`, or an MCP error result.
  - Limit: sipnab refuses `ttl_secs: 0` rather than banning forever.
  - Effect: with no TFPS installed, sipnab refuses a ban as one it could not ask TFPS about (`502`), not `installed: false`.
- **The home page's voice-stack tiles name the role, not the product.**
  - Effect: the tiles are "SIP proxy", "Media relay", "Call history", "Metrics", "Attack blocking" and "Call records", each with its pair of links.
  - Effect: each tile says what its project does and how sipnab works beside it; Inspect, Diagnose and Export say how sipnab helps your team.

### Fixed

- **The home page no longer says sipnab asks rtpproxy for its counters.**
  - Effect: sipnab asks rtpengine only; with rtpproxy it reads the control traffic and asks nothing.
  - Was: some pages said sipnab "never bans anything".
  - Effect: they now say it never decides a ban itself, and asks TFPS only when an operator asks and `--allow-action` enables it.
- **The home page's Homer tile shows its colored top trim without a hover.**
  - Was: it was the only tile without a color, so its trim was blank until the pointer was over it, and then white.

## [0.5.195] - 2026-09-28

### Changed

- **Every step of the fourteen voice-stack guides ran on clean Debian 13 and Ubuntu 24.04.**
  - Effect: troubleshooting items and uninstall steps ran too; putting rtpengine, Homer, Prometheus or the vCon server on its own machine is now commands.
  - Effect: the pages wait for the vCon server's database, the recorder, Homer's first capture and Prometheus's first scrape, which each lost a race once.
  - Effect: troubleshooting items quote what the software prints, and each page's "Tested on" section names the machines and sections they covered.
  - Limit: the TFPS guides build TFPS from `master` at `984577dc`, the first commit with `tfps_ctl --json`, until a release carries it.
  - Effect: the OpenSIPS and Kamailio guides explain the apt lock that unattended upgrades hold on a new machine.

## [0.5.194] - 2026-09-28

### Added

- **Two guides for the SIP server the voice-stack guides build on.**
  - Effect: [Use OpenSIPS as your voice stack's SIP server](docs/opensips.md) installs OpenSIPS 4.0 from its packages or source, as a proxy in each call's path.
  - Effect: [Use Kamailio as your voice stack's SIP server](docs/kamailio.md) does the same with Kamailio 6.1 from its project's packages; each proves it with a test call.
  - Effect: each has a sipnab companion, [Run sipnab beside OpenSIPS](docs/opensips-sipnab.md) and [Run sipnab beside Kamailio](docs/kamailio-sipnab.md).
  - Effect: each runs both proxies on one machine: OpenSIPS on 5060, Kamailio on 5062, sipnab with `--portrange 5060-5062`.
  - Effect: every command ran as written on clean Debian 13 and Ubuntu 24.04; the home page's voice-stack section links all four.

### Changed

- **Every voice-stack guide now serves four readers.**
  - Effect: one with no SIP server yet, one running OpenSIPS (packages or source), one running Kamailio, and one running both.
  - Effect: each add-on guide's "Before you start" names the steps to skip, finds the configuration and module directory of either OpenSIPS install, names the module package.
  - Effect: the rtpengine, Homer and Prometheus guides each have a "With Kamailio" section with a configuration that ran.
  - Effect: TFPS needs nothing from the proxy and says so, and the titles drop "OpenSIPS".
- **The vCon server guide states Kamailio's gap plainly.**
  - Limit: Kamailio has no SIPREC module, in 6.1 or on its development branch, so it cannot record calls into vcon-server.
  - Effect: [Send sipnab's vCons to a vCon server](docs/vcon-sipnab.md) is how a Kamailio stack gets vCons; its new Kamailio section ran with Kamailio.

### Fixed

- **Guide steps that failed, or passed by luck, on a clean machine.**
  - Was: a source build's `/usr/local/etc/opensips` is readable by root alone, so the configuration lookup found nothing; it now runs under `sudo`.
  - Was: `systemctl enable --now` left a running sipnab on its old flags after a drop-in changed; the sipnab guides now `enable`, then `restart`.
  - Was: Homer's and the vCon server's first test queried before heplify-server's tables or the conserver's worker existed; both now wait.
  - Was: with both proxies on one machine, a wider capture filter alone gave no vCons for Kamailio's calls; the guide also sets `--portrange`.
- **The OpenSIPS and Kamailio guides' troubleshooting now quotes what the software says.**
  - Was: Kamailio 6.1 reports a function with no module loaded as `parse error in config file` and `unknown command, missing loadmodule?`, not `bad config file`.
  - Was: the pages said `opensips-cli`'s error for OpenSIPS 3's command name lists the accepted names; it does not.
  - Effect: the page explains that SIPp can report a call through Kamailio as successful when its `BYE` got no answer.
  - Effect: every block of the four SIP server guides ran on clean Debian 13 and Ubuntu 24.04, uninstall included.

## [0.5.193] - 2026-09-27

### Added

- **Two voice-stack guides for Prometheus and Grafana.**
  - Effect: [Add Prometheus and Grafana](docs/prometheus.md) builds OpenSIPS with `httpd` and `prometheus`, runs both, and watches a test call move OpenSIPS's dialog counter, without sipnab.
  - Effect: [Add sipnab's metrics to Prometheus](docs/prometheus-sipnab.md) runs sipnab as a service with metrics beside Prometheus, scrapes it, and imports `contrib/grafana`'s dashboard.
  - Effect: every command ran as written on clean Debian 13 and Ubuntu 24.04.
- **Two voice-stack guides for Homer.**
  - Effect: [Add Homer](docs/homer.md) runs heplify-server, homer-app and PostgreSQL, and finds a call OpenSIPS sent over HEP, without sipnab.
  - Effect: [Connect sipnab to Homer](docs/homer-sipnab.md): OpenSIPS sends the same HEP to sipnab, and sipnab on a second machine forwards its capture under its own capture id.
  - Effect: every command ran as written on clean Debian 13 and Ubuntu 24.04; the forwarding case ran on two machines.
- **Two voice-stack guides for rtpengine.**
  - Effect: [Add rtpengine](docs/rtpengine-relay.md) builds rtpengine and OpenSIPS, anchors every call's media on the relay, and proves it with a test call, without sipnab.
  - Effect: [Let sipnab name rtpengine's media](docs/rtpengine-sipnab.md) names the relay's media by asking about calls already up, or from its mirrored control plane.
  - Effect: every command ran on clean Debian 13 and Ubuntu 24.04, the two-machine case on two machines; the home page links both.

### Changed

- **The OpenAPI document lists the alternatives of a `nullable` reference in a different order.**
  - Effect: utoipa 6 writes the reference first and `null` second; utoipa 5 wrote them the other way round.
  - Effect: with each `oneOf`'s alternatives sorted the old and new documents are identical, so the contract a client codes against stays the same.

### Fixed

- **A live capture measures media by default.**
  - Was: with no filter of your own, the generated kernel filter admitted SIP only, so every default live capture, the packaged service's too, reported no media.
  - Effect: it now also admits UDP on any port whose first payload byte marks RTP version 2, over IPv4 and IPv6; `--no-rtp` keeps it signaling-only.
  - Effect: with `--hep-listen` as well as `-d`, the interface takes the media only; it used to take the signaling twice and no media.
  - Was: the TUI's status line said `SIP + RTP` while the filter admitted no RTP; it now describes the filter it runs with.
- **The vCon server guide's uninstall removes rtpengine's build dependencies.**
  - Was: it purged the two rtpengine packages but left `ngcp-rtpengine-build-deps`, and with it every package the build had pulled in.

## [0.5.192] - 2026-09-26

### Added

- **The runnable examples page shows which languages have a program for each step.**
  - Effect: a table of six languages (Rust, Python, Go, JavaScript, C, C++) by six steps (configure, capture, read, command, process, stop).
  - Effect: "Not yet" marks where a language has no program, and a test holds the table to the programs in `clients/`.
  - Docs: [runnable examples](https://sipnab.com/docs/examples/).
- **The home page links the voice-stack guides.**
  - Effect: a new "Add it to your voice stack" section follows "What you can do with it".
  - Effect: it has a card each for vCon and TFPS, linking the stand-alone install guide and the sipnab guide.
- **The Python examples on the API clients page are programs that run.**
  - Effect: the `requests` client, `httpx` poller, failed-call monitor and pagination example are under `clients/python/`, held byte for byte to the page.
  - Effect: `clients/python/requirements-examples.txt` pins `requests` and `httpx` by hash.
  - Effect: the monitor and pagination example read `SIPNAB_URL` and `SIPNAB_API_KEY` like the other examples, and each says `401` on a wrong key.
  - Docs: [API clients](https://sipnab.com/docs/api-clients/).

### Fixed

- **A live `--export-vcon` writes the container when the call ends; a stop writes nothing.**
  - Was: on `-d` or `--hep-listen`, `--export-vcon <CALL-ID> --vcon-out <FILE>` wrote only when sipnab stopped, so SIGTERM left call data on disk.
  - Effect: the container goes to `--vcon-out` or stdout about ten seconds after the call ends; a stopped live run writes nothing.
  - Effect: a run that ends on its own (`--duration`, `--autostop`) writes the call then if not yet written; `-I` runs still write at the end.
  - Limit: it still fails when the Call-ID never appeared, and a live run refuses `--redact` and `--redact-map`, which work with `-I`.
- **The configuration reference describes `[tfps] db` as sipnab passes it.**
  - Was: it said `--db=<path>`; sipnab passes `--db` and the path as two arguments, as a wrapper standing in for `tfps_ctl` receives them.
  - Docs: [`[tfps]`](docs/config-reference.md#tfps).
- **A TUI that cannot start exits 1 and says why.**
  - Was: with no terminal, `sipnab -I <file>` logged `TUI error: No such device or address` and exited 0, so scripts saw a run that worked.
  - Effect: it prints `sipnab: the terminal UI could not start: <reason>. It needs a terminal; add -N for a run without one.`
  - Effect: that goes to stderr even with logging off, and it exits 1 after the normal shutdown.

## [0.5.191] - 2026-09-26

### Added

- **`clients/python/vcon_forward.py` sends the vCons sipnab writes to a vCon server.**
  - Was: sipnab's `--export-vcon-dir` spool was a queue nothing drained.
  - Effect: it posts each container to vcon-server's scoped ingress route, and deletes it only once the server took it and the file has not changed.
  - Effect: it stops on a refused key and moves a container the server rejects to `rejected/`.
  - Limit: it uses the Python standard library only.
  - Docs: [Install the forwarder](docs/vcon-sipnab.md#install-the-forwarder).

### Security

- **`thread_local` goes from 1.1.9 to 1.1.10, which fixes two advisories against 1.1.9.**
  - Effect: the advisories are an out-of-bounds read and an integer underflow in this transitive dependency.
- **The Go example clients declare Go 1.26, not 1.24.**
  - Was: 1.24 stopped receiving security updates when 1.26 came out; CI already built them with Go 1.27.1.

### Fixed

- **`--export-vcon-when` containers carry the call's audio when the run kept it.**
  - Was: the spool writer built every container without audio, so with `--retain-audio` a call with media read as one without.
  - Effect: the spool's recording is byte-identical to the single-call `--export-vcon` one for the same call.
- **The systemd unit in the `.deb` and `.rpm` can start.**
  - Was: it ran `/usr/local/bin/sipnab` while both packages install `/usr/bin/sipnab`, so `systemctl start sipnab` failed with `status=203/EXEC`.
  - Was: it passed `-d %i` though not a template, opened the REST API everywhere with no key, logged every SIP message, and took port 9100.
  - Effect: it captures on every interface as the `sipnab` user, with only `CAP_NET_RAW` and `CAP_NET_ADMIN`, and logs to syslog.
  - Effect: it serves metrics on `127.0.0.1:9090` and leaves the API off.
- **A live `--export-vcon-when` writes each container while the capture runs, none at a stop.**
  - Was: on `-d` or `--hep-listen` the spool stayed empty while the capture ran, and sipnab wrote every container at the stop.
  - Effect: sipnab writes a matching call's container about ten seconds after the call ends; SIGTERM, Ctrl-C or an MCP client leaving writes nothing.
  - Effect: a run that ends on its own (`--duration`, `--autostop`) writes only calls not yet written; `-I` runs still write at the end.
  - Limit: a live run refuses `--redact`, `--redact-map` and `--content-deny-tombstone`, which still work with `-I`.
- **MCP tool schemas no longer name number formats JSON Schema does not define.**
  - Was: input and output schemas carried formats such as `uint32`, `uint64`, `int64` and `double`, 205 of them across 69 tools.
  - Was: the validator of the MCP TypeScript SDK warned `unknown format "uint"` for each, and a strict validator refuses such a schema.
  - Effect: the server no longer advertises them; the `minimum: 0` bounds and any format JSON Schema does define stay.

## [0.5.190] - 2026-09-25

### Added

- **The code examples on the API client and deployment pages are complete programs that run.**
  - Effect: the Go, TypeScript and Rust clients of [Call the REST API from code](https://sipnab.com/docs/api-clients/) are programs under `clients/`, held byte for byte.
  - Effect: so are the Go, JavaScript, Python and TypeScript examples of the [REST API](docs/rest-api.md), [Prometheus metrics](docs/prometheus-metrics.md) and [MCP deployment](docs/mcp-deploy.md) pages.
  - Effect: the Go, JavaScript and Python programs check the HTTP status and exit non-zero on failure; the Python ones need only the standard library.
  - Was: the Rust example lacked `serde_json` and `urlencoding`, TypeScript printed `pdd=—ms`, and Go discarded errors, printing a zero value for a wrong token.
  - Effect: the deployment page's loop for a Server-Sent Events reply is the one `clients/python/mcp_probe.py` runs.
- **Three AI-task programs show what an agent does with sipnab over MCP.**
  - Effect: `clients/python/agent_triage.py` pages `list_dialogs`, asks `get_capture_report`, prints a verdict by state and the calls for `triage_call`.
  - Effect: it runs over MCP stdio, or over HTTP with a read-scoped token minted from a signing key, and prints the same verdict on both.
  - Effect: `evidence_handoff.py` has `build_evidence_package` and `generate_repro` write a package and SIPp scenario per call under `--mcp-file-root`.
  - Effect: `aggregate_for_model.py` cuts an `aggregate_dialogs` answer to a byte budget by folding whole buckets into `other_count`; `mcp_calls.py` serves both transports.
  - Docs: [Runnable examples](docs/client-examples.md), linked from the [MCP guide](docs/mcp.md).
- **Five operator-task programs, one per multi-step cookbook recipe.**
  - Effect: [`triage.py`](docs/client-examples.md) turns `--json-analyze` into a verdict and exit status; a capture with no dialog to judge is inconclusive.
  - Effect: `failed_calls.py` groups failed calls by final response code over REST and names calls answered and never acknowledged.
  - Effect: `one_way_audio.py` prints one call's one-way diagnosis, its asymmetry signals, and whether the loss is the network's or the capture's.
  - Effect: `scanner_ban.py` bans through `POST /v1/tfps/ban` only sources `--recommend-block` finds no counter-evidence for, counting a ban once TFPS lists it.
  - Effect: `customer_export.py` exports one customer's calls from rotated captures, removes it if another customer shares an address, and prints its `tshark` command.
- **Four runnable examples of what sipnab does that a single-capture tool does not.**
  - Effect: `clients/python/leg_correlate.py` joins one call across two sipnabs; its table no longer cuts `G722,PCMU` to `G722,P`.
  - Effect: `clients/python/vcon_validate.py` checks exported vCons against the working group's schema file with `jsonschema`.
  - Effect: `clients/python/hep_senders.py` prints a HEP collector's sender roster.
  - Effect: `examples/tls_plaintext_records.rs` runs the half of TLS-without-keys that needs no kernel, on records laid out as the BPF program publishes them.
  - Docs: [Runnable examples](docs/client-examples.md).

### Fixed

- **`--mcp-tools core` now carries `get_capture_report`.**
  - Was: a server set up as recipe "Set up the MCP server for a hosted agent" says could list calls but not judge the capture's health.
  - Effect: the core profile is now nine tools.
- **A build without vCon export now refuses every vCon flag instead of exporting nothing.**
  - Was: in a build without the `vcon` feature (musl tarballs, `-noaudio` packages), `--export-vcon-when` with `--export-vcon-dir` exited 0 and wrote nothing.
  - Effect: sipnab refuses `--export-vcon`, `--export-vcon-when`, `--export-vcon-dir`, `--vcon-digest` and `--vcon-max-inline-media` before any capture opens.
  - Effect: the message names each flag given and the feature that provides it.
- **A `netmap:` capture on a silent link now stops on SIGTERM and at `--duration`.**
  - Was: libpcap's netmap module waits for a frame inside its own read, so on a link with no traffic sipnab never got control back.
  - Effect: a thread beside each live capture calls `pcap_breakloop` when a stop is due; the capture ends without reading what waits in the queue.
  - Effect: on a silent veth pair, the fixed build exited in 30 to 71 ms after SIGTERM, where the older one still ran after 15 seconds.

## [0.5.189] - 2026-09-24

### Added

- **`sipnab-bpf-types` 0.1.2 documents how to read its records, and reads them itself.**
  - Was: the crate behind `--uprobe-backend bpf` had no example on its docs.rs page, and the reading rules lived only in sipnab's private decoder.
  - Effect: its README is its docs.rs front page: what the crate powers, how to turn the capture on, and every example runs as a doctest.
  - Effect: `TlsRecord::read` refuses a short sample and bounds the payload by `len`, `MAX_PAYLOAD` and the bytes that arrived.
  - Effect: `TlsRecord::socket_addrs` reports a peer only under `FLAG_HAS_TUPLE`; sipnab now uses these functions and requires `sipnab-bpf-types` 0.1.2.
  - Docs: [uprobe walkthrough](docs/uprobe-walkthrough.md#walkthrough-the-ebpf-backend).
- **`--reg-flood` takes its counting window and transaction timeout from you.**
  - Was: a fixed one-second window, and a 32-second timeout, Timer F of [RFC 3261 section 17.1.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.2.2) at T1 500 ms.
  - Was: that timeout is wrong with a longer T1 ([section 17.1.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.1) recommends one on slow links) or a longer proxy timer.
  - Do: set `--reg-flood-window <SECS>` (`[security] reg_flood_window_secs`, default 1, range 1-3600).
  - Do: set `--reg-flood-transaction-timeout <MS>` (`[security] reg_flood_transaction_timeout_ms`, default 32000, range 1000-600000); sipnab refuses a value out of range by name.
  - Docs: [Registration-flood timers](docs/troubleshooting.md#registration-flood-timers) gives the value for an OpenSIPS `fr_timeout` or Kamailio `fr_timer`.
- **Each release publishes a symbol file for every binary it ships.**
  - Was: the stripped binaries named no functions in a backtrace or core dump.
  - Effect: `sipnab-<version>-<target>.debug` (Linux, `-noaudio` included) and `sipnab-<version>-<target>.dSYM.zip` (macOS) pair with the binary by build ID or UUID.
  - Limit: the shipped code stays the same; the release strips the binary as before.
- **A crash report records what the published symbol file resolves.**
  - Effect: an `Image:` section gives the GNU build ID or Mach-O UUID, the load base and the target triple.
  - Effect: a `Raw frames` list gives each frame as `sipnab+0x` and an offset, such as `sipnab+0x1233`.
  - Do: resolve the frames with `addr2line`, `llvm-symbolizer` or `atos` against the matching `.debug` or `.dSYM`.
  - Docs: [Send us a crash report](docs/troubleshooting.md#send-us-a-crash-report).

### Changed

- **The musl tarballs and `-noaudio` packages read ZIP and 7z archives, with passwords.**
  - Was: there `-I evidence.zip`, `-I evidence.7z` and `--archive-password*` refused with "archive passwords need the 'archive' feature".
  - Effect: every release binary now has the `archive` feature, as the [CLI reference](docs/cli-reference.md#archives) already said.
  - Limit: the no-audio feature set is `full` minus `audio`, `plugins` and `vcon`.
- **The published binary size ceiling is 18 MB, up from 17 MB.**
  - Effect: `archive` added 459,264 bytes to an aarch64 musl no-audio build; the 0.5.188 x86_64 musl binary sat 642,104 bytes under 17 MB.
  - Limit: nobody measured the growth on x86_64.
  - Docs: the homepage and the [install guide](docs/install.md) quote the new figure.

### Fixed

- **A wrong password no longer opens a 7z, one time in 256.**
  - Was: when the wrong key's noise began with 0x00, LZMA2 ended the member early, empty, with no error.
  - Was: sipnab took that password as right, reported the member empty and tried no other password.
  - Effect: a member that ends before its declared size is an error; a trial counts it against the password.
- **A `netmap:` capture no longer crashes on the first frame its filter drops.**
  - Was: libpcap's netmap module returned such a frame with no data, and sipnab copied from address 0 and the capture thread died.
  - Was: it looked like a crash at shutdown, since the dropped frame is usually IPv6 link chatter on an idle link.
  - Effect: the capture loop checks that libpcap delivered a packet before it copies, and reads again when it delivered none.
- **`--reg-flood` says when the capture cannot show a credential failure.**
  - Was: a capture with the REGISTERs and not the `401`/`407` answers reported nothing, which reads as "nobody was guessing passwords".
  - Effect: the run ends with `reg_flood cannot establish credential failures`, or `reg_flood cannot establish the outcome of N of M credentialed REGISTER(s)`.
  - Effect: MCP `security_findings` and `GET /v1/security/findings` carry it in an always-present `observation_gaps` array, refreshed every five seconds live.
  - Limit: it names no source, files no finding and never reaches a jail line; a retransmitted REGISTER counts once.

## [0.5.188] - 2026-09-23

### Fixed

- **`-L` shows the TLS and WebSocket legs OpenSIPS and Kamailio trace.**
  - Was: sipnab read only protocols 6, 17 and 132: `no transport (IP protocol 22)`, `ESP not NULL-encrypted (IP protocol 50)`.
  - Effect: OpenSIPS [`tracer.c`](https://github.com/OpenSIPS/opensips/blob/5fa4e627187f23544e702db0a47dbe877a407117/modules/tracer/tracer.c#L3584-L3591) sends 22 (`IPPROTO_IDP`) for TLS and 50 (`IPPROTO_ESP`) for WS and WSS; a HEP message now decodes so.
  - Effect: OpenSIPS's own [`proto_hep.c`](https://github.com/OpenSIPS/opensips/blob/5fa4e627187f23544e702db0a47dbe877a407117/modules/proto_hep/proto_hep.c#L1132-L1138) reads them back the same way.
  - Effect: Kamailio [`siptrace_hep.c`](https://github.com/kamailio/kamailio/blob/24cbec17f6030f7a9a3c632f0a0842a37b46bdf5/src/modules/siptrace/siptrace_hep.c#L480-L495) sends 22 for all three; a top Via of `SIP/2.0/WS` or `SIP/2.0/WSS` narrows it, and WSS is a new transport name.
  - Credit: Reported by Giovanni Maruzzelli ([@gmaruzz](https://github.com/gmaruzz)) in [#301](https://github.com/NormB/sipnab/issues/301).
- **A traced reply to a WebSocket client shows as WS or WSS, not TCP.**
  - Was: Kamailio traces a sent message with its socket's protocol ([`siptrace.c`](https://github.com/kamailio/kamailio/blob/24cbec17f6030f7a9a3c632f0a0842a37b46bdf5/src/modules/siptrace/siptrace.c#L1393)), so a WebSocket reply arrives as 6.
  - Effect: the top Via narrows a 6 to WS or WSS.
  - Limit: for HEP input only; on a captured frame 50 is ESP, sipnab refuses 22, 6 is TCP, and other numbers stay NOT DECODED.
- **`--hep-parse` reads the transport of a traced message the way `-L` does.**
  - Was: it labeled every message it unwrapped from a capture file or an interface UDP.
  - Effect: the same tracer feed now reads the same through `-L` and from a file.
- **A HEP message stays out of TLS decryption and the ESP decoder.**
  - Was: with `-d any --keylog <file> -L`, a HEP message marked TCP joined the wire's held partial TLS record, which then never decrypted.
  - Effect: a HEP message marked 6 or 50 never reaches TLS decryption or the ESP decoder.
- **`--portrange` no longer filters HEP messages on `-L` or `--hep-parse`.**
  - Was: a proxy tracing SIP on 7060 needed `--portrange 1-65535` before any of its messages showed.
  - Limit: `--portrange` filters SIP that sipnab captures itself as before.
- **A decrypted WSS leg is SIP over WSS.**
  - Was: sipnab kept only decrypted plaintext that was SIP, so WebSocket frames carrying SIP produced no messages.
  - Effect: a decrypted WebSocket frame carrying SIP is that message, labeled WSS on any port, as it arrives or when its keys come later.
  - Effect: frames join across records, split within one, and a fragmented message joins ([RFC 6455 section 5.4](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.4)) up to 65,536 bytes.
  - Effect: the HTTP upgrade head reads across records up to 8,192 bytes, so sipnab keeps OpenSIPS's first reply after its `101 Switching Protocols`.
  - Credit: Found while reproducing [#301](https://github.com/NormB/sipnab/issues/301).
- **An unfinished or broken WebSocket frame counts in the NOT DECODED line.**
  - Was: such a frame vanished.
  - Effect: the line counts a frame the capture never finished, or one that breaks RFC 6455.
- **sipnab reads `--keylog` before it drops privileges.**
  - Was: a run as root that dropped to `nobody` could capture the wire but not read a keylog only the proxy's user could read.
  - Effect: the error `Failed to initialize TLS decryptor: Loading keylog from <path>` now carries the reason, such as `No such file or directory`.
  - Effect: `--keylog-watch` keeps reading what the producer appends, through the file opened before the drop.
  - Credit: Found while reproducing [#301](https://github.com/NormB/sipnab/issues/301).
- **Key recovery under `--keylog-watch` no longer loses the packet that follows the keys.**
  - Was: sipnab analyzed the recovered messages instead of the packet that ran the recovery; 0.5.187 loses a different message in the same run.
  - Was: recovered messages copied that packet's origin, DSCP and HEP metadata, so wire records could report as HEP input.
  - Effect: recovered messages come in addition to the packet, each built from its own record as wire TLS, in capture-time order.
  - Credit: Found while reproducing [#301](https://github.com/NormB/sipnab/issues/301).
- **`-L` no longer loses every HEP message marked TCP.**
  - Was: sipnab sent each to its TCP reassembler, which needs sequence numbers HEP lacks, so it counted as neither SIP nor NOT DECODED.
  - Effect: a HEP payload reads as one whole message, as uprobe reads already did.
  - Limit: TCP captured from an interface or a file still goes through reassembly.
  - Credit: Found while reproducing [#301](https://github.com/NormB/sipnab/issues/301) against OpenSIPS and Kamailio.

## [0.5.187] - 2026-09-22

### Added

- **`-I` reads password-protected ZIP archives.**
  - Effect: stored or deflated members, unencrypted, WinZip AES (128, 192 or 256-bit) or ZipCrypto, nested in a tar or holding one; sipnab leaves no decrypted copy.
  - Do: give passwords by `--archive-password-file`, `--archive-password-command`, `--archive-password-stdin`, credential `archive-password`, `SIPNAB_ARCHIVE_PASSWORD` or `--archive-password` (warns).
  - Effect: sipnab refuses a password file you own that others can read, as ssh refuses a key; the command runs without a shell.
  - Effect: sipnab tries a non-ASCII password in NFC, NFD, CP437, CP850 and CP1252 as one attempt; `--archive-password-encoding` pins one.
  - Limit: requires the new `archive` feature, part of `full`.
- **sipnab reports a locked ZIP member and never shows a password.**
  - Effect: each locked member gets a `Skipping` line: `encrypted, and no password was supplied` or `encrypted, and no password supplied opens it`.
  - Effect: a named archive of which nothing opens fails the run with exit status `1`; ZipCrypto warns once per archive that it protects nothing.
  - Effect: the password appears in no log line, error or output, and a run holding one turns core dumps off.
- **sipnab asks for an archive password on the terminal.**
  - Effect: when no configured password opens a member, it prompts on `/dev/tty` with echo off, naming archive, member and attempt, three tries per archive.
  - Effect: an empty entry skips the archive, Ctrl-C stops the run, and sipnab restores the terminal on every path; it asks even with stdin redirected.
  - Do: pass `--no-password-prompt` to never ask; with no terminal it never asks or waits.
  - Limit: `-O`, `--strip-secrets` and `--write-annotated` from a decrypted member warn once that they write unencrypted; the annotated copy's comment says so.
- **The TUI asks for an archive password in a popup.**
  - Effect: opening or re-scanning a protected ZIP from the file browser shows the archive, the member and attempt n of 3, masked one dot per character.
  - Effect: Ctrl-R shows the input until the next attempt, Esc skips the archive, Ctrl-U clears, and a paste arrives whole.
  - Effect: the session remembers the password per archive until another capture opens; the status line counts locked members and marks ZipCrypto.
  - Effect: the action trail records `archive_password_accepted` or `archive_locked_members_skipped`; sipnab asks for `-I` archives' passwords on the terminal before the TUI draws.
- **REST takes an archive password in the `Sipnab-Archive-Password` header.**
  - Effect: on `GET /v1/captures/compare`, for that request only, tried after the operator's passwords; a locked archive answers 422 `encrypted_no_password` or `encrypted_wrong_password`.
  - Limit: only from a loopback client unless you set `--api-accept-archive-passwords`, else 403; a password-like query parameter gets 400 on every route.
  - Limit: 5 wrong passwords per client per archive in 15 minutes earn 429 with `Retry-After`, each audited at `warn` by token fingerprint.
  - Effect: every such response is `Cache-Control: no-store`, and OpenAPI documents the header as `format: password`.
- **`-I` reads 7z archives, password-protected ones included.**
  - Effect: LZMA and LZMA2 members, unencrypted or AES-256, with or without an encrypted member list, nested in a tar or holding one.
  - Effect: one password opens the archive, from the same sources as a ZIP's, tried in NFC and NFD forms.
  - Limit: sipnab refuses an archive asking for more than 2^24 key-derivation rounds as `bound_exceeded (7z key derivation)`.
- **MCP takes no archive password, on any tool.**
  - Effect: sipnab refuses a call with a password-like argument before dispatch and audits it as `[REDACTED]`; the file-opening tools refuse unknown arguments.
  - Effect: `open_capture` opens encrypted ZIPs with the operator's passwords; `capture_status` says when members stayed locked; `list_captures` marks `encrypted`.

### Changed

- **The docs and site read one idea at a time, titled by task.**
  - Effect: the docs split long paragraphs and semicolon-joined sentences, and references such as "recipe 11" name and link their target.
  - Effect: independent setup commands become numbered steps with one command and one copy button each, on the docs and on /download.
  - Effect: the command-line reference opens with a "Start here" list of the six flags a first run needs.
  - Effect: page titles, the Docs menu and the sidebar read as tasks, such as "Install sipnab"; links carry the title of the page they open.
- **The REST API client examples work when pasted.**
  - Was: the curl examples kept the bearer token in a shell variable, which word splitting broke, so every authenticated call sent a malformed header.
  - Effect: each example is its own block with the header written out; the status-code note says which limits answer 503.
- **The site shows its content on every device and reader.**
  - Was: the homepage cards and stat tiles stayed blank until a script saw them scroll into view.
  - Was: code-block badges and the hover-only copy button hid long commands and never showed on a touch screen.
  - Effect: both now show; Call-IDs such as `busy-3a2b1c@192.0.2.30` are no longer rewritten to `[email protected]` by the CDN.
- **The homepage starts with something a newcomer can run.**
  - Effect: "Install and open your first capture" sits under the hero: install, download the sample, open it, `-N --report`, capture live.
  - Effect: the hero defines HEP, its animation has a pause button (WCAG 2.2.2), and the standards bands moved to `/standards/`.
  - Effect: the MCP demo's title is "Ask an AI agent about a capture" and says its commands run from a source checkout.
- **The site's docs navigation and notes are one list each.**
  - Effect: the Docs dropdown and sidebar share one task-first list in groups such as "Start here" and "Connect other tools".
  - Effect: the glossary, the command-line triage tutorial and the authentication page are on the site, under "Start here".
  - Effect: the notes lead with how-tos; post-mortems sit behind a disclosure, and kind chips read "How-to", "Feature" and "Post-mortem".
  - Was: the build page said "Rust 1.97+" while the crate needs 1.98.

## [0.5.186] - 2026-09-22

### Added

- **`-I` reads archives of captures.**
  - Effect: a `.tar`, `.tgz` or `.tar.gz` reads like the unpacked directory, every capture inside joining the set in capture order.
  - Effect: gzip members and nested archives unwrap too, up to four layers, each recognized by its bytes rather than its name.
  - Effect: every member sipnab does not read gets a `Skipping` line with the reason, and the closing `-I resolved to` line counts them.
  - Limit: sipnab skips empty members, links, device nodes, sparse files and formats it does not unwrap, such as ZIP or `zstd`.
  - Was: `-I` failed with libpcap's `unknown file format`; `--input-name` now filters an archive's members.
- **The same archives open everywhere a capture does.**
  - Effect: the TUI file browser and MCP `list_captures` list `.tar`, `.tgz` and `.tar.gz` and load one as the captures it holds.
  - Effect: so do MCP `open_capture`, `find_in_captures` and `compare_captures` and the REST compare route.
  - Effect: `--cores` reads an archive's members as the single-threaded reader does.
- **Frame pointers name archive members, and resolve.**
  - Effect: a packet from an archive carries `<archive>/<member>#<ordinal>` as its frame pointer.
  - Effect: `--show-frame`, MCP `show_evidence`, `decode_frame` and `decode_ng_frame` read that member back out of the archive.
  - Limit: MCP confines the archive to `--mcp-file-root` by name, as it does a capture.
- **`sipnab_run` reports an archive cut short.**
  - Effect: `archives.cut_short` in the `--json-dialogs` trailer and a line in the `INCOMPLETE RUN` block say sipnab could not unpack an archive to its end.
  - Effect: the run exits `1`; members past that point are in no report.
- **sipnab reads SIP inside ESP with NULL encryption.**
  - Effect: when the trailer, the padding and the inner TCP or UDP checksum prove NULL encryption, sipnab reads the SIP an IMS lab sends.
  - Effect: this works over IPv4, IPv6 and fragmented datagrams.
  - Limit: ESP that fails those checks stays unread, and `NOT DECODED` names it `ESP not NULL-encrypted (IP protocol 50)`.
- **The capture-quality line counts holes in TCP streams.**
  - Effect: sipnab resumes at the next SIP message behind a missing segment and says how many holes it skipped and how many bytes they spanned.
- **Filter on any header: `header.<name>`.**
  - Was: the DSL matched a closed list such as `from.user`, `ua` and `call_id`, and everything else only through a `payload` substring search.
  - Effect: `header.x-cid == 'abc'` or `header.p-asserted-identity =~ 'sip:alice@'` selects a dialog by any header of any message, repeated ones included.
  - Effect: names compare without case, and a compact form names its long form ([RFC 3261 section 7.3.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.3)), so `header.k` is `header.Supported`.
  - Limit: a name holds at most 256 bytes; it works in `--filter`, the TUI filter dialog, REST and MCP.

### Changed

- **The cookbook's goal table groups its recipes into eight tasks.**
  - Effect: it lists "Export one call to a conversation archive as a vCon".
  - Effect: it lists "See who is on a recorded call".
  - Effect: it lists "Send a carrier the capture with your notes on the frames".
  - Effect: the second recipe "Block a scanner with a rule sipnab wrote, after reading the evidence" is 10d.
- **Two cookbook recipes carry names for what the reader wants to do.**
  - Effect: "Decrypt SIP over TLS when you can restart the phone or server — key log file (SSLKEYLOGFILE)".
  - Effect: "Let an AI agent ask sipnab about your calls".
- **The troubleshooting and reference pages read task-first.**
  - Effect: troubleshooting gives vCon export failures a section; the filter page opens with examples; the output page starts with "Which output do I want?".
  - Effect: the authentication page puts its steps first, and the minimal config example sets the device, the signaling ports and a diagnosis threshold.
- **The documentation index lists each page once, by task.**
  - Effect: tutorials are install, the command-line triage and the TUI walkthrough; MCP deployment and TLS-without-keys moved to the grouped how-to guides.
- **Maintainer detail moved out of the user pages.**
  - Effect: the encapsulations page opens with a "Can sipnab read my capture?" table, with what a live capture needs per wrapper.
  - Effect: the CLI reference's note on the generated BPF filter is two sentences; the install page's release-gate rationale sits in a collapsed block.
  - Effect: the MCP deployment page is now "Connect an AI agent to sipnab", says which scenarios last ran on which release, and shows a `jq` query.
- **A command-line tutorial and a glossary.**
  - Effect: `docs/first-cli-triage.md` takes a sample call to a per-call table, the failed calls, one call's report and a `jq` pipeline, with real output.
  - Effect: `docs/glossary.md` defines PDD, MOS, B2BUA, HEP and the other terms, each as sipnab computes it; the README and TUI walkthrough link it.
  - Do: with no capture of your own, start with `curl -LO https://sipnab.com/demos/sample-call.pcap`.
- **The TUI reads as plain words.**
  - Effect: the header names the source, such as `Live capture: eth0` or `File: call.pcap`, where `-I` said `Online (any)`, and counts `Dialogs: 3 shown of 5`.
  - Effect: line 2 is the capture (BPF) filter and line 3 the view filter; panels wrap, and carrier metrics define ASR, NER and ACD.
  - Effect: every key bar offers `F1 Help`, `F1` and `?` open help from analysis views, and help gains a TERMS section.
  - Effect: errors carry their severity, so `File not found` draws red; the clipboard error says to install `xclip` or press F12 and drag.
  - Effect: the dashboard names each MOS band, the save dialog fits 24 rows, and the default text color follows the terminal.
- **`--max-gunzip-bytes` bounds a `-I capture.pcap.gz` too.**
  - Was: sipnab inflated a compressed capture to a temporary file with no bound, though the documentation said libpcap did it.
  - Effect: the ceiling covers that file and every gzip layer of an archive, summed across one input, so a nested gzip bomb stops too.
  - Do: raise `--max-gunzip-bytes` for a `.pcap.gz` that inflates past 1 GiB.
- **A new YANG revision, `sipnab-diagnosis@2026-09-22`.**
  - Effect: the ICMP media finding's unit changed in a description; no node, identity or type changed, and the 2026-09-21 file stays beside it.
  - Docs: `pyang --check-update-from` holds the pair to [RFC 7950 section 11](https://www.rfc-editor.org/rfc/rfc7950.html#section-11).
- **A member whose link type sipnab does not decode no longer ends a filtered run.**
  - Was: a BPF filter that failed to compile against such a file, such as an LTE MAC log, ended the run.
  - Effect: both readers skip it with a line saying why, and every such file gets a line naming its link type.
  - Limit: a filter that fails against a link type sipnab decodes still ends the run.
- **Nothing sipnab sends carries an `X-` prefix ([RFC 6648](https://www.rfc-editor.org/rfc/rfc6648.html)).**
  - Effect: the REST audio header `x-sipnab-audio-partial` is now `Sipnab-Audio-Partial`, and the site drops `X-Frame-Options: DENY` for `frame-ancestors 'none'`.
  - Do: leg correlation no longer defaults to `X-Call-ID`; name it in `[sip] xcid_headers`, or rely on [RFC 7989](https://www.rfc-editor.org/rfc/rfc7989.html) `Session-ID`, strategy 0.
  - Limit: `X-Content-Type-Options: nosniff` stays, as the WHATWG Fetch Standard names it, with no other spelling.
  - Limit: headers in a capture read as before, such as `X-Asterisk-HangupCause` and `X-CID` ([RFC 6648 section 2](https://www.rfc-editor.org/rfc/rfc6648.html#section-2)).

### Fixed

- **A-law audio decoded with inverted polarity.**
  - Was: every PCMA sample came out negated, `0xD5` as -8 and `0x55` as +8, the reverse of `sox` and FFmpeg.
  - Effect: sipnab computes the table from the ITU-T G.711 formula; levels, clipping and MOS were right, but exported WAV files had inverted phase.
- **An oversized REST request body is a 413, not a 400.**
  - Was: the 1 MiB body limit answered 400, telling the client it sent malformed JSON.
  - Effect: `POST /v1/persistence`, `/v1/tfps/ban`, `/v1/tfps/unban` and `/v1/vcon/validate` answer 413, and the OpenAPI document lists it.
- **`--srtp-keys` warns when it loads keys.**
  - Was: a run at `-q` or `SIPNAB_LOG=warn` never said it used hand-supplied key material.
  - Effect: it logs `manual SRTP keys loaded from <file> — use only in test environments` as a warning.
- **`--reg-flood` matches a challenge without a `Via` branch, and not after Timer F.**
  - Was: an [RFC 2543](https://www.rfc-editor.org/rfc/rfc2543.html) client sends no branch, so a branchless credential-stuffing run counted no failures.
  - Effect: with no branch the detector matches the `Call-ID` and `CSeq` of the transaction.
  - Effect: a REGISTER's transaction closes at Timer F, 32 seconds ([RFC 3261 section 17.1.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.2.2)), so a 401 minutes later no longer counts.
- **The documentation says what sipnab does, and its commands paste and run.**
  - Was: 31 lines put a placeholder such as `<call-id>` inside a shell block, which the shell reads as a redirect; each now sets a variable.
  - Was: recipe "Triage a pcap fast" said `sipnab -N -I capture.pcap` printed "dialog count, methods, average PDD"; it now shows `--report` and `--problems`.
  - Was: troubleshooting quoted `unsupported link type 0` and said DLT 0, 9 and 276 had no decoder; its example now runs over link type 147.
  - Was: troubleshooting counted 33 filter fields for 32 plus any header, and said only G.711 exports audio; it now points to the recipe listing Opus.
- **The install, REST and TUI guides match the release binaries.**
  - Was: the TUI walkthrough showed `▸` for selected dialogs, which show `[*]`; the REST guide asked a release user for `--features api`.
  - Effect: the REST guide checks `--version` and reads `SIPNAB_API_KEY` through `sudo --preserve-env`, not from the command line `ps` shows.
  - Was: the install page called sipnab one static binary, when only the musl build is, and left `plugins`, `bpf` and `vcon` out of `native`.
  - Was: it sent MCP deployment readers to the wrong page and said packages remove `/etc/sipnab/sipnab.toml`, which none ships or removes.
  - Effect: three sentences of the README and CLI reference a find-and-replace had damaged read plainly again.
- **sipnab obeys an empty `xcid_headers` list.**
  - Was: sipnab ignored `with_xcid_headers(vec![])`, so a configuration that turned correlation headers off got the default back.
- **A missing TCP segment no longer hides the rest of the connection.**
  - Was: sipnab held every later byte behind the hole until a buffer ceiling, a FIN or eviction, so the SIP after it never appeared.
  - Effect: once another packet shows the hole is no reordering, both readers resume at the next message start and release the rest at the end.
- **A retransmission no longer counts as a second message.**
  - Was: on a connection joined after its SYN, each TCP retransmission, and each copy another interface recorded, reported its SIP message again.
  - Effect: a direction silent for longer than the reassembly TTL, in capture time, starts afresh.
- **Duplicate IP fragments no longer drop the datagram.**
  - Was: on `any`, the second copy of a forwarded fragment read as an overlap, and sipnab discarded the datagram and its SIP.
  - Effect: sipnab ignores an exact copy of a held fragment ([RFC 8200 section 4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5)); differing overlaps still drop it.
- **A failed DNS lookup no longer reads as undeliverable media.**
  - Was: an ICMP error quoting a DNS message whose ID began with RTP's version bits joined `ICMP: media undeliverable`.
  - Effect: the quoted DNS question marks it as not media, and the finding says errors where it said flows.
- **A killed kill-worker no longer reads as alive after the defense turned off.**
  - Was: `is_alive` answered "running" after the reader saw the pipe of a worker killed by SIGKILL close and disabled the defense.
  - Effect: `is_alive` treats the closed pipe as the end of the worker.
- **Skipping the first file of a set no longer kills the run.**
  - Was: the run died with `Capture thread exited before signaling ready`.
  - Effect: the first file sipnab reads signals readiness.

## [0.5.185] - 2026-09-22

### Added

- **The capture analysis has a published, closed JSON schema.**
  - Effect: `--json-analyze`, `GET /v1/report` and MCP `get_capture_report` open with `schema_version: 1`; the JSON is otherwise byte-identical.
  - Effect: `tests/schemas/capture_analysis.schema.json` allows no unlisted value at any depth: finding `kind`, severity, unit and evidence count label.
  - Effect: the OpenAPI `CaptureReport` component is that schema, where it typed `findings` as a list of `{}`.
- **The `sipnab-diagnosis` YANG module.**
  - Effect: a YANG 1.1 model of the capture analysis, committed at `yang/sipnab-diagnosis@2026-09-21.yang`; `sipnab --print-yang-module` prints it.
  - Effect: every finding kind and evidence count label is an identity described by its title, so the module catalogs what the analysis reports.
  - Docs: [YANG export](docs/output-formats.md#yang-export---yang-analyze).
- **The capture analysis as [RFC 7951](https://www.rfc-editor.org/rfc/rfc7951.html) JSON, on every door.**
  - Effect: `--yang-analyze`, `GET /v1/report?format=yang-json` (`application/yang-data+json`) and MCP `get_capture_report` with `format: "yang-json"` validate against `sipnab-diagnosis`.
  - Effect: integers wider than 32 bits are strings, each finding carries an explicit `rank`, and a character YANG cannot carry becomes U+FFFD.
  - Limit: sipnab runs no NETCONF or RESTCONF server.
- **An analysis narrowed by a filter says so.**
  - Effect: when `--filter` or a diagnostic alias narrowed the dialogs, `--json-analyze` carries `filter`, the expression, and `--analyze` prints it.
  - Was: a narrowed analysis read like a whole capture with fewer calls in it.
- **sipnab names the libpcap it runs.**
  - Effect: the second line of `sipnab --version` holds `pcap_lib_version()` and the alternate backends (netmap, DPDK, DAG, SNF) its banner names.
  - Effect: MCP `server_capabilities`, REST `GET /v1/capabilities` and the TUI help show the same; `-V` still prints the one build line.
  - Limit: a gnu build or a package reports the host's library; a musl tarball reports the libpcap 1.10.6 it embeds.
- **The install page covers macOS capture backends and warns before `netmap:`.**
  - Effect: the `*-apple-darwin` tarballs and Homebrew on macOS load the libpcap of macOS, which carries no alternate backend; the table now says so.
  - Effect: the musl row says 0.5.183 and earlier speak only netmap API 13, which current kernel modules refuse; 0.5.184 builds against API 14.
  - Limit: a `netmap:` capture takes the interface's traffic away from the host while it runs, so it belongs on a capture-only port.
- **Operator notes as pcapng packet comments: `--notes FILE --write-annotated OUT -I CAPTURE`.**
  - Effect: each note becomes a packet comment on the frame its `--json` pointer names; the copy keeps the frames byte for byte and no decryption secrets.
  - Limit: sipnab refuses, and writes nothing, when a named frame's bytes no longer match.
  - Limit: it refuses a note over 4096 bytes or holding a control character, an SDES `inline:` key, a TLS key-log line or a digest `response=` value.
  - Limit: sipnab never reads a packet comment back, so `--json` over the copy matches the original.
  - Docs: [Operator notes file](docs/output-formats.md#operator-notes-file).
- **Operator notes in the TUI.**
  - Effect: `C` on a message in the call flow or raw view opens an editor; the ladder marks the row `✎`.
  - Effect: a PCAP-NG save writes notes as packet comments, the NOTES format writes the notes file, and `sipnab -I <capture> --notes FILE` resumes.
  - Limit: a classic PCAP save refuses rather than drop notes, and quitting or opening another capture asks first until a notes file holds the notes.
  - Docs: [Operator notes](docs/keybindings.md#operator-notes).
- **A HEP listener names a sender that goes silent while others keep sending.**
  - Effect: the listener keeps a roster of senders by claimed capture id and address, and logs `sender 7@192.0.2.5 silent for 30s` once per silence.
  - Effect: on return it logs `HEP listener on 0.0.0.0:9060: sender 7@192.0.2.5 resumed after 45s silent`.
  - Do: `--hep-silence-warn` sets the threshold.
  - Limit: `[limits] max_tracked_peers` bounds the roster; sipnab admits and counts senders past it but does not name them.
- **Every surface reports who feeds a HEP collector.**
  - Effect: `--hep-senders` prints the roster at the end of a headless run; `GET /v1/hep/senders` and MCP `hep_senders` return the same bytes.
  - Effect: `s` in the TUI capture-health panel opens a HEP senders view; `capture_health` carries the listener's counts under `hep`.
  - Effect: Prometheus gains `sipnab_hep_senders`, `sipnab_hep_datagrams_received_total` and `sipnab_hep_datagrams_refused_total{reason}`, with no per-sender label.
  - Limit: the capture id is what the sender claims; sipnab never proves it.
  - Docs: [HEP senders](docs/keybindings.md#hep-senders).
- **A `--hep-send` agent says when its exports fail.**
  - Effect: it counts packets sent, failures by step (`connect`, `tls_handshake`, `write`) and reconnects; a headless run ends with a line, `warn` on failure.
  - Effect: `runtime_stats` and `GET /v1/runtime` carry `hep_export`; Prometheus gains `sipnab_hep_export_packets_total` and `sipnab_hep_export_failures_total{kind}`.
  - Limit: over UDP, "sent" means handed to the kernel, and a collector that is down produces no error.
  - Was: a failed forward was only a `debug` line.

### Security

- **`--kill-scanner` sends from a process of its own.**
  - Was: the worker was a thread beside the parsers, holding the `CAP_NET_RAW` raw sockets for the whole run.
  - Effect: the parent creates every socket the worker sends through and closes its own copies, so the parsing process holds no kill-path socket.
  - Effect: the worker drops root and every capability, clears `PR_SET_DUMPABLE`, sets `PR_SET_NO_NEW_PRIVS`, and gets no API key, signing key or HEP secret from the environment.
  - Effect: if the worker dies, sipnab reports the defense disabled once, counts held requests as lost, and the capture carries on.
  - Limit: the parsing process can still open an ordinary UDP socket, and a `--setup-caps` install keeps its file capabilities for the whole run.

### Fixed

- **The analysis docs describe the fields it has.**
  - Was: output-formats promised a per-finding `summary` field, and the REST and MCP references named `--report` where the CLI form is `--analyze`.
  - Was: the REST reference tied `complete: false` to a retention cap only; it is false for any `blind` finding.
- **`[security] kill_scanner = true` spoofs kill responses as `--kill-scanner` does.**
  - Was: sipnab opened the raw socket only for the flag and `-K`, so a config-armed run answered from its own port despite `CAP_NET_RAW`.
- **One malformed pcapng block no longer costs the names and TLS secrets after it.**
  - Was: the metadata reader stopped at the first block it could not decode, silently dropping later name-resolution and decryption-secrets records.
  - Effect: sipnab frames blocks by their lengths, skips and counts a malformed one and logs it; only an untrustworthy block length stops the walk.
- **A pcapng saved from the TUI says its frames were rebuilt.**
  - Effect: its section comment, like MCP `export_capture`'s, says the MAC addresses, IP ids and checksums were not on the wire.
- **A TUI pcap save that fails to flush no longer reports "Saved".**
  - Was: a disk that filled at the end of the write left a short file under "Saved N packets".
  - Effect: the status line reports the write error.
- **A HEP sender whose every packet the listener refuses now trips the silence warning.**
  - Was: every arriving packet reset the watch before the allowlist, rate limit, parser or authentication saw it, so a wrong key kept it quiet.
  - Effect: the warning reads `no packets admitted for 30s`, naming the main refusal such as `auth_mismatch`, and a peer that sent them.
  - Do: `--hep-silence-warn <SECS>` sets the threshold; `0` turns the warning off.

## [0.5.184] - 2026-09-21

### Changed

- **The published binary-size ceiling is 17 MB.**
  - Effect: the release build refuses a binary over 17 MB, where the homepage and build docs quoted 16 MB.
  - Was: the 0.5.183 x86_64-musl binary was 16,498,184 bytes, 279,032 under 16 MB, and single releases grew by up to 221,184.

### Security

- **An unreadable or empty `--metrics-auth-file` no longer starts an open metrics endpoint.**
  - Was: sipnab logged the credential error and the endpoint came up with no authentication, exit 0.
  - Effect: it is a startup error, as the `--api` and `--mcp` key files already were.
- **An unreadable `--hep-auth-file` no longer forwards HEP unauthenticated.**
  - Was: `--hep-send` logged the error and sent the capture's signaling without the shared secret.
  - Effect: the run exits 2 before sending anything, the refusal `-L` already makes.

### Fixed

- **A STUN finding far outside its call keeps its reason.**
  - Was: the time caveat replaced the note naming the address STUN offered, which appears nowhere else in the evidence.
  - Effect: the caveat follows that note.
- **Port-range, WebSocket and ICMP findings count every entry.**
  - Was: the loops stopped at the 10-row evidence cap, so SIP discarded on 12 ports summed only the busiest ten.
  - Was: ICMP endpoints past the cap went uncounted as omitted.
- **The relay reconciler no longer says "never asked" about a port it just asked.**
  - Was: when a port's own lookup spent the last allowed transaction, the reconciler said the budget ran out though the relay answered "not mine".
- **Uprobe frames keep counting across sweeps.**
  - Was: the reader numbered frames from zero on every 20 ms drain, so one process's messages named each other's frames.
  - Effect: the ordinal belongs to the reader and saturates rather than wrapping, as the BPF back end's does.
- **`--calls-only` shows the whole call.**
  - Was: it printed only the INVITE request of each call, dropping the responses, the ACK and the BYE.
  - Effect: every message of an INVITE dialog shows; REGISTER, OPTIONS and SUBSCRIBE dialogs do not.
  - Do: a script that counted `-c` output as one line per call now sees every message of each call.
- **`--cores N` no longer blames the kernel when the device fails to open.**
  - Was: the probe logged that the kernel refused `PACKET_FANOUT` for every failure, a mistyped interface name included.
  - Effect: it says the probe could not open the device, and keeps the kernel wording for a real refusal.
- **`--relay-stats-interval` names a malformed relay address.**
  - Was: a live run with an unparseable `--rtpengine-control` refused as though the run read a file.
- **Every reader counts a frame the capture cut short as snapped.**
  - Was: only the `--cores` reader counted one; the default, merged-pcapng, live, TUI and `open_capture` readers reported a snapped capture as whole.
  - Was: a snapped frame that failed to decode counted as a decode error that "reached sipnab intact".
  - Effect: sipnab reports it as a truncated frame, with the other snapped frames.
- **`--cores` counts every record it read.**
  - Was: it printed the packets its workers parsed, so a 3-record capture with one undecodable frame read "2 packets".
  - Was: it then put that frame at "1 of 2", a share at which the NOT DECODED line calls a run mostly blind.
- **The netmap capture backend in the static musl builds works.**
  - Was: their libpcap requested netmap API 13, which current netmap refuses, so `--device netmap:<iface>` failed with `EINVAL` (Invalid argument).
  - Effect: the headers are netmap master at 389daea (API 14); libpcap 1.10.6 built on them captured through `netmap:` on Debian 13, kernel 6.12.
  - Limit: 0.5.183 and earlier carry the API-13 build.

## [0.5.183] - 2026-09-21

### Changed

- **`rmcp` 3.4.0, `smallvec` 1.16.1 and `socket2` 0.6.5.**
  - Effect: what the MCP server sends in its handshake stays the same; rmcp 3.4.0 only renames the type `ServerInfo` to `ServerConfig`.

## [0.5.182] - 2026-09-19

### Changed

- **A release tag publishes to crates.io without waiting for approval.**
  - Effect: the `crates-io` job runs as soon as the GitHub release exists; the environment still admits only `v*` tags.

### Fixed

- **The call list's timing column header names what it shows.**
  - Was: it read "Date" in every mode, and no mode shows a date.
  - Effect: the header follows `t`: `Start`, `+Prev` (time since the dialog above; the default, and Scaled) or `+First` (since the first dialog).
  - Limit: the F10 selector and `visible_columns` still call it `Date`, so saved layouts still apply.
  - Was: the keybindings page named Absolute as the default mode, where the default is Delta-prev.

## [0.5.181] - 2026-09-19

### Fixed

- **Pcap export no longer embeds TLS keys by default (breaking change).**
  - Effect: `raw` is the default; select `encrypted+dsb` with `--pcapng` to include keys for Wireshark.
  - Effect: the unimplemented `decrypted` plaintext mode exits 2 before capture starts.
  - Was: `decrypted` exported encrypted packets with keys.
- **Explicit MCP credentials follow their documented precedence.**
  - Effect: `--mcp-token`, then `--mcp-token-file`, then `SIPNAB_MCP_TOKEN`.
- **Registration-flood alert rules bind to the detector.**
  - Effect: both `reg-flood` and `reg_flood` name it.
  - Limit: an unknown rule name fails startup, from configuration too.
- **Diagnostic flags combine with explicit filters.**
  - Effect: diagnostic flags stay OR-combined with each other, then AND-combined with `--filter`.
- **Operator documentation describes the shipped behavior.**
  - Effect: `--single-line` restricts regex dots to a line, `--wireshark` prints a filter, and the TUI filter has structured fields.
  - Effect: MOS is in Stream Detail, scanner-kill uses a thread, and the packaged service starts REST and metrics.

### Added

- **Runnable client examples have a published index.**
  - Effect: Python clients live under `clients/python/`, test dependencies install from `clients/python/requirements-test.txt` pinned by hash, and the site publishes the library guide.
  - Effect: the public Rust API re-exports `bytes` and `chrono` and exposes partial-parse status to external callers.
- **A release tag publishes to crates.io, after the GitHub release exists.**
  - Effect: the `crates-io` job of `release.yml` uploads through crates.io trusted publishing, so no stored credential exists; the token ends with the job.
  - Effect: [`scripts/publish-crates.py`](scripts/publish-crates.py) checks the tag against `Cargo.toml` and uploads only versions crates.io lacks, so `sipnab-bpf-types` goes up only when it changes.
  - Limit: only `v*` tags may use the `crates-io` environment, and each publish waits for the owner's approval.
  - Was: each crates.io upload ran by hand from a clean checkout of the tag.
  - Docs: [Releases](docs/internals/build-ci-release.md#releases).

## [0.5.180] - 2026-09-18

### Fixed

- **The documentation names and links every section it cites.**
  - Was: a bare `§7` said nothing about where; 1,503 stood in 142 files, this changelog and the rustdoc docs.rs publishes included.
  - Effect: each names its target and links it: "[RFC 3261 section 17.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.3)", an IETF draft's section, a standard's page, or a heading.
  - Effect: all 1,041 RFC section links in the tree point at a section that exists, checked against the HTML of each RFC.
  - Limit: a quote inside a code block or code span keeps its `§`, since it reproduces the program's output.
- **Citations that named the wrong section name the right one.**
  - Effect: `iat` freshness is [RFC 8224 section 6.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2), not 4.4 (6 places); TLS 1.3 key update is [RFC 8446 section 7.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.2), not 4.6.3.
  - Effect: the UAS ACK wait is [RFC 3261 section 13.3.1.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.3.1.4), not 17.2.1; a 2xx ACK takes a new branch per [RFC 3261 section 8.1.1.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.7), not 17.1.1.3.
  - Effect: a G-PDU is [3GPP TS 29.281](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1699) clause 7.1, not 7.3; vCon `redacted` is [draft-ietf-vcon-vcon-core-03 section 4.1.8](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-03#section-4.1.8), not 4.1.
  - Effect: codes 607 and 608 cite [RFC 8197 section 5.1](https://www.rfc-editor.org/rfc/rfc8197.html#section-5.1) and [RFC 8688 section 5.1](https://www.rfc-editor.org/rfc/rfc8688.html#section-5.1), where they cited `§?`.
  - Effect: code 199 cites [RFC 6228 section 1](https://www.rfc-editor.org/rfc/rfc6228.html#section-1), not the example flow in [RFC 6228](https://www.rfc-editor.org/rfc/rfc6228.html) section 9.1.
- **The crate's front page on docs.rs shows five examples that run.**
  - Was: the 0.5.179 Quick Start was `no_run`, imported `parse_sip` and `parse_packet` without calling them, and looped over packets doing nothing.
  - Effect: five examples run as tests and check what they show: SIP and SDP parsing, `DialogStore`, the filter language, capture reading, RTP and MOS.
- **The front page no longer promises a semver contract.**
  - Was: it said "the documented public API is the semver contract" while `docs/library.md` declared the library API unstable.
  - Was: the 0.5.179 notes called `docs/library.md` that front page; it compiles as doctests and never renders.
  - Effect: the front page carries the same stability statement.
- **"Zero-copy SIP parsing" was not true.**
  - Was: the crate and `sip` module descriptions claimed zero-copy parsing and lazy header extraction.
  - Effect: they say `parse_sip` copies a borrowed slice once and decodes every header value into an owned `String` at parse time.
  - Effect: `parse_sip_bytes` keeps a message's raw bytes and body as views of the capture buffer.
- **`sipnab-bpf-types` 0.1.1 carries a README and its license texts.**
  - Was: 0.1.0 went to crates.io without a README and without either license of its "MIT OR Apache-2.0".
  - Effect: 0.1.1 adds both license files and a README saying you almost certainly want `sipnab` instead.
  - Limit: crates.io versions cannot change, so 0.1.0 stays; `sipnab` 0.5.179 depends on `^0.1.0`, so new installs take 0.1.1.

## [0.5.179] - 2026-09-18

### Added

- **sipnab reads TFPS through its upstream JSON mode, and says what to install.**
  - Effect: [TFPS](https://github.com/sippulse/tfps) gained `tfps_ctl --json` in [sippulse/tfps#6](https://github.com/sippulse/tfps/pull/6), merged into `master` on 2026-09-18.
  - Effect: where `tfps_ctl` answers `unknown option: --json`, REST, MCP and the TUI say where `--json` is and that TFPS must come from `master`.
  - Effect: `GET /v1/tfps/dropped` and `tfps_dropped` say that no TFPS build, release or `master`, has a `dropped` subcommand yet.
  - Limit: no tagged release carries `--json` yet; v0.2.1 rejects it.
  - Effect: `tfps_ctl` from `master` at `984577dc` answers `status`, `log`, `ban`, `banned` and `unban` in the keys sipnab expects.

### Fixed

- **The TFPS labels page asks TFPS for one page, and says so.**
  - Was: `tfps_labels` and `GET /v1/tfps/labels` promised the whole log for `limit` `0` or absent, but TFPS then answers 50 rows.
  - Effect: sipnab asks for the caller's `limit`, else a page and one row (`--api-max-rows` or `--mcp-max-rows`, 1,000 by default).
  - Effect: `truncated` is right, and `total` is how many TFPS returned, at most a page and one row.
  - Do: for the whole log, run `tfps_ctl log --json --limit N` on the TFPS host.
- **sipnab refuses an IPv6 address before asking TFPS.**
  - Was: TFPS's block map is IPv4, so an IPv6 `ban` or `unban` failed in `tfps_ctl` and became a `502` or MCP `internal_error`.
  - Effect: it is now `400` or `invalid_params` (-32602), by one rule for both surfaces.
- **The TFPS examples in the REST and MCP references show what sipnab sends.**
  - Was: they showed the replaced draft: `rule`, `verdict: "blocked"`, [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) strings and refusals `self`, `ignoreip`, `invalid`.
  - Effect: they show `reason`, `disposition: "block"`, epoch seconds and the refusals `local`, `declared`, `kernel` and `not-blocked`.
- **`--evidence-out` no longer tells readers to pipe into `tfps_ctl ingest`.**
  - Was: no TFPS build has `ingest`; it exists only on a branch of the NormB/tfps fork that upstream has not merged.
- **`cargo install sipnab --features full` works: sipnab is on crates.io.**
  - Was: the download page, install guide and five other pages advertised it, and it failed because crates.io had never held the crate.
  - Effect: `sipnab-bpf-types`, the record layout shared with the eBPF program, publishes alongside sipnab, and the dependency names its version.
- **The published crate ships only what a build needs.**
  - Effect: `src/`, the manifests, README, licenses, CHANGELOG and the 22 files the code embeds; the `.crate` is 3,918,333 bytes.
  - Effect: `cargo install sipnab` installs no test-fixture generator (`src/bin/gen_fixture.rs`) next to sipnab.
  - Was: 1,042 files compressing to 10,452,860 bytes, 32,900 under crates.io's 10 MiB limit.
- **docs.rs builds the documented `full` feature set.**
  - Effect: for `x86_64-unknown-linux-gnu`, set in `[package.metadata.docs.rs]`.
  - Limit: it leaves out `bpf`, whose build script needs a nightly toolchain, and `wasm`, a different build of the crate.

### Changed

- **The library API is unstable.**
  - Effect: [`docs/library.md`](docs/library.md) says any release, a patch release included, can change a public item; the supported interface is the program.
  - Do: a library dependent pins the exact release with `=`.
  - Was: three of the last ten releases removed or rewrote public items, so a plain `"0.5"` requirement would have broken on `cargo update`.
- **`llms-full.txt` holds every eBPF load-verification row again.**
  - Was: the published aggregate dropped 0.5.177's row and claimed 0.5.178 ran on 0.5.177's kernel and library count.
  - Effect: the generator rebuilt it from the markdown sources, which were always right.
- **Two yanked crates left `Cargo.lock`.**
  - Effect: `chacha20` 0.10.0 → 0.10.2 and `spin` 0.9.8 → 0.9.9.

## [0.5.178] - 2026-09-17

### Fixed

- **Site pages no longer shift when fonts load, and sipnab.com serves the fonts.**
  - Was: Inter and JetBrains Mono came from fonts.bunny.net with `display=swap`, which moved the download page's platform tiles on arrival.
  - Effect: the same files ship under `/fonts/` with `font-display: optional`; browsers contact no third-party font host, and the Content-Security-Policy names none.
  - Limit: a connection too slow to deliver the font within about 100 ms of first paint shows that page view in the system font.
- **The download page no longer tells ARM users they have an Intel CPU.**
  - Was: the banner read the CPU from the user agent, which says `X11; Linux x86_64` or `Intel Mac OS X 10_15_7` on ARM too.
  - Effect: the banner names only the operating system.
  - Effect: where Chromium's client hints report the real CPU, the page outlines the matching tiles and badges them "your CPU", moving nothing.
- **The download page no longer jumps when it detects your platform.**
  - Was: the banner painted empty, then filled after an asynchronous CPU query and pushed the page down 35 pixels.
  - Effect: detection runs as soon as the browser parses the banner, from the user agent; the CPU query only corrects a disagreeing architecture.
  - Effect: with JavaScript off, the banner stays hidden rather than reading "Detected: —" with no platform.
- **Config and duration parsers reject malformed input instead of panicking.**
  - Was: a color such as `#€uvw` panicked on a UTF-8 boundary.
  - Was: a `--duration` or `--alert-rule` window or cooldown large enough to overflow `u64` seconds panicked in debug builds and wrapped in release builds.
  - Effect: the color's hex body must be ASCII, and both duration parsers reject an overflowing value.
- **The REST API accepts a lowercase `bearer` authorization scheme.**
  - Was: sipnab matched `Bearer` case-sensitively and answered `Authorization: bearer <token>` with 401.
  - Effect: the scheme matches without regard to case, as [RFC 7235](https://www.rfc-editor.org/rfc/rfc7235.html) requires.
- **Fraud, registration-flood, dialog-limit and lint-cap flags reject `0`.**
  - Effect: `--reg-flood-threshold`, `--fraud-short-call`, `--fraud-wangiri-calls`, `--fraud-sequential-calls`, `--fraud-volume-multiplier`, `--fraud-volume-min-calls`, `--limit` and `--lint-max-per-rule` take `1..`.
  - Was: the config keys refused `0`, but the flags took it and silently disabled or inverted the detector they configure.
  - Was: for example `--reg-flood-threshold 0` reported every REGISTER as a flood, and `--limit 0` tracked no dialogs.
- **`[names] dns_cache_entries` and `--quality-threshold` are now checked at startup.**
  - Was: `[names] dns_cache_entries = 0` passed from a config file, though sipnab refused `--dns-cache-entries 0`; names then flickered.
  - Was: `--quality-threshold nan` stopped `--on-quality-exec` from firing, and a negative value fired it on every stream.
  - Effect: `[names]` validates at startup, and `--quality-threshold` rejects a non-finite value or one outside its 1.0-5.0 MOS scale.
- **Opening a new capture in the TUI drops the prior time-window filter.**
  - Was: loading cleared the filter text but kept the `After`/`Before` bounds, so the second capture hid dialogs with no filter shown.
- **The MCP `get_dialog` default page respects `--mcp-max-rows`.**
  - Was: with `max_messages` omitted, it returned 100 messages, more than the row cap allowed.
- **The MCP `search_by_time` tool carries the untrusted-data note.**
  - Was: it returns a capture-derived, attacker-chosen `call_id` and was the only such tool without the note.
- **Security findings carry capture time, not wall-clock time.**
  - Was: each finding and `--alert-json` line carried the wall-clock time, so a replayed pcap showed when the process ran.
  - Effect: findings carry the capture time the event fired at, so evidence timelines and the findings since-cursor work on replays.
- **An answered call's outcome is its 2xx, not a later failure.**
  - Was: a call answered with 200 that then saw a re-INVITE 488 reported 488 and counted as Failed in endpoint counts and ASR/NER.
  - Effect: a 2xx wins when one exists; the highest failure code stands only when the call has no 2xx.
- **sipnab skips an SDP clock rate of zero.**
  - Was: `a=rtpmap:96 opus/0` set a clock rate of 0 and made jitter NaN or Inf in JSON, Prometheus, the call report and `SIPNAB_JITTER`.
  - Effect: sipnab skips the entry and keeps the static payload-type clock rate.
  - Was: a Prometheus `_sum` of `inf` made the whole scrape unparseable.
- **sipnab rejects zero split, autostop and business-hours values.**
  - Was: `--split filesize:0` or `duration:0` rotated on every byte or packet, filling a directory with empty files.
  - Was: `--autostop duration:0` or `filesize:0` stopped at once, and `--business-hours 8-8` made every call read as off-hours.
  - Effect: each parser rejects the degenerate value and says why.
- **Reordered RTP packets no longer count as loss.**
  - Was: a reorder like `1, 3, 2, 4` rewound the cursor, so the `4` read as a gap and inflated loss and the MOS penalty.
  - Effect: the cursor only moves forward, and sipnab credits back a sequence presumed lost that arrives late; a real gap still counts.
- **The `/v1/stats` percentiles agree with `/v1/dialogs/rates`.**
  - Was: for `[10, 20, 30, 40]`, `/v1/stats` gave p50 30 while `/v1/dialogs/rates` and MCP `group_dialogs` gave 20.
  - Effect: all three use nearest rank (`ceil(p/100 · n)`), which always names an observed sample.
- **TURN relay channels no longer show RTCP as phantom media streams.**
  - Was: RTCP types 192–223 outside 200–207, such as legacy FIR/NACK, showed as phantom media SSRCs under a TURN relay channel.
- **The heuristic RTP detector's candidate map has a bound.**
  - Was: it grew one entry per RTP-shaped flow, so datagrams from spoofed pairs grew it without limit.
  - Effect: it evicts at 8192 entries, as the STUN, TURN and DNS stores do.
- **A message cut off right after its header separator sets `parse_error`.**
  - Was: a message ending at `\r\n\r\n` that declared `Content-Length: 100` read as clean.
- **A display name's escaped quote is no longer truncated.**
  - Was: `"O\"Brien"` became `O\`.
  - Effect: `\"` and `\\` quoted-pairs are unescaped ([RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) quoted-string).
- **The SIPREC `boundary` parameter name matches in any case.**
  - Was: sipnab missed `BOUNDARY=`, so the multipart body did not split and the recording metadata went missing.
  - Effect: parameter names compare without case, per [RFC 2045 section 5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1).
- **Filter-DSL ordering operators agree with equality on the tolerance boundary.**
  - Was: jitter 30.0004 matched both `rtp.jitter == 30` and `rtp.jitter > 30`, while `rtp.jitter <= 30` was false.
  - Effect: all six operators share one notion of equality.
- **A non-finite filter-DSL number is a parse error.**
  - Was: `nan`, `inf` and `infinity` parsed, so `msg_count == nan` silently matched nothing.

### Security

- **The digest-leak detector no longer misses case- and boundary-based evasions.**
  - Was: an uppercase `DIGEST` evaded every check, nothing flagged `MD5-sess`, and `qop=` inside `realm="qop=x"` hid a missing `qop`.
  - Effect: the scheme matches without case, sipnab flags `MD5-sess`, and parameters parse at real auth-param boundaries with quoted values respected.
- **A quoted display name can no longer steal the addr-spec.**
  - Was: NAT detection read the host from a decoy URI inside `"<sip:x@public>" <sip:real@private>`, letting an endpoint suppress it.
  - Was: registration expiry read a decoy from `"x>;expires=99" <sip:alice@192.0.2.10>;expires=3600`, masking a de-registration.
  - Effect: both skip the quoted display name, which [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1) lets hold `<`, `>` and `;`.
- **`--wireshark` and `--tshark-filter` escape the Call-ID before it reaches a filter or shell.**
  - Was: a Call-ID holding `"` could widen the display filter to nearly everything.
  - Was: one holding `'` could break out of the `-Y` argument, so pasting the printed command ran attacker-supplied shell commands.
  - Effect: sipnab escapes each Call-ID for the filter and shell-quotes the whole command and the filename, as the MCP tool already did.
- **A crafted STIR/SHAKEN `iat` cannot overflow the freshness check.**
  - Was: with `--stir-shaken`, an `iat` of `i64::MIN` panicked a debug build and gave a wrong `VerificationStatus` in a release build.
  - Effect: an absurd `iat` reads as `Expired` ([RFC 8224 section 6.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2), Step 4).

## [0.5.177] - 2026-09-17

### Added

- **A time-range filter in the TUI.**
  - Effect: the call-list filter dialog gains `After` and `Before` fields (RFC 3339), a half-open `[after, before)` window that applies with no other filter.
  - Effect: it agrees at the boundary with `GET /v1/dialogs` and MCP `search_by_time`.
  - Limit: a malformed timestamp keeps the dialog open, names the field and keeps the typed text.
- **Security findings in the TUI, fed live.**
  - Effect: `a` from the call list opens the alerts of the armed detectors: detector, source address, evidence and time, as `GET /v1/security/findings` reports.
  - Effect: the TUI builds the scanner, fraud, digest and reg-flood detectors from the same flags, so `sipnab -d eth0 --fraud-detect` starts instead of exiting 2.
  - Limit: the TUI only records findings, never acts on kill or jail effects, and with no detector armed says nothing was watching.
  - Limit: the `--cores` parallel reader still builds no detector and keeps that refusal.
- **A TFPS-observe view in the TUI.**
  - Effect: `x` from the call list shows the enforcing peer's state from `tfps_ctl`; `b` lists bans with rule, evidence and enforcement, `d` per-source drop counters.
  - Effect: it asks off the UI thread, and an absent peer shows the peer's own "not installed" words, not an empty list.
- **An RFC-conformance view in the TUI.**
  - Effect: `f` on a call lists its conformance findings with severity, RFC citation (`RFC 3261 §8.1.1.7`), source message and observed, expected and explanation.
  - Effect: it agrees with `GET /v1/dialogs/{id}/lint` and MCP `lint_dialog`.
- **An SDP offer/answer timeline view in the TUI.**
  - Effect: `o` on a call shows each offer and answer with codecs, media anchor and direction.
  - Effect: it marks mid-call events: hold, resume, codec change, T.38 switch, a moved anchor, a transfer.
  - Effect: it reads the same field as MCP `get_sdp_timeline` and the JSON export.
- **A call-volume histogram in the TUI.**
  - Effect: `b` from the call list draws dialogs per time bucket, 60 seconds by default as in `GET /v1/timeline`, keeping empty intervals so a lull shows.
- **A capture-health view in the TUI.**
  - Effect: `h` from the call list shows loss, decode and media-path counters, and a degraded flag when a loss counter moved.
  - Effect: these are the `capture_quality` counters of `GET /v1/stats`.
- **Relay holdings in the TUI.**
  - Effect: `H` in the relay-stats view lists the Call-IDs the live relay holds now, with a truncation flag for a bounded set, as `GET /v1/relay/holdings` does.
  - Limit: it transmits like the other relay modes, off the UI thread, with the same refusal classes (`not_configured`, `not_permitted`, `refused`, `unreachable`).
- **A per-endpoint rollup view in the TUI.**
  - Effect: `e` from the call list shows the selected call's source address: dialogs by method and state, INVITE outcomes, REGISTER state, banners and RTP streams.
  - Effect: it agrees with `GET /v1/endpoints` and MCP `describe_endpoint`.
- **Compare two calls in the TUI.**
  - Effect: check two calls with `Space`, then `c` shows them side by side, flagging differing state, final status, message count and request methods.
  - Effect: it names the same differences as `GET /v1/dialogs/compare` and MCP `compare_dialogs`.
- **A carrier-metrics view in the TUI.**
  - Effect: `m` from the call list shows ASR, NER and ACD per destination IP, as `GET /v1/dialogs/rates` reports.
  - Effect: a group whose INVITEs never got a final response shows `—`, not zero.
- **A top-talkers view in the TUI.**
  - Effect: `g` from the call list ranks source IPs by dialogs, messages, INVITEs, answered and failed, as MCP `top_talkers` and `GET /v1/talkers` do.
- **`GET /v1/relay/holdings` and `/v1/relay/holdings/{call_id}`.**
  - Effect: the first lists every Call-ID the live relay knows, the second one call's tags, ports and SSRCs, as MCP `query_relay` reports.
  - Limit: they transmit one control request, so `--api-allow-relay-query` gates them on a live source.
  - Effect: a refusal is HTTP 200 with a classification such as `not_permitted` or `not_configured`.
- **`GET /v1/captures/compare` diffs two capture files by aggregate.**
  - Effect: per dimension, it counts dialogs per bucket in each capture and the movement, ranked so the largest change is first, as MCP `compare_captures` does.
  - Do: set `--api-file-root`; the route answers `503` until then.
  - Limit: it takes a bare filename and refuses a separator, `..` or a symlink out of the root; REST returns bucket values raw.
- **`GET /v1/dialogs/{call_id}/audio` returns a call's audio as `audio/wav`.**
  - Effect: mono for one direction, stereo for two, with a note naming the version and every gap, such as a wrapped payload ring.
  - Effect: the bytes equal MCP `export_audio` and the vCon's inline audio, so the file verifies against the container's `content_hash`.
  - Limit: an unknown Call-ID is `404`; a dialog with no retained payload sipnab can decode is `422`, naming why.
  - Do: it needs `--retain-audio`.
- **`GET /v1/security/findings` lists what the armed detectors recorded.**
  - Effect: `scanner`, `fraud`, `digest` and `reg_flood` findings, newest first, filtered by `kinds`, a `since` RFC 3339 cursor and `limit`; `total_matched` counts every match.
  - Effect: `detection_armed` tells an empty list apart; when false, a `note` says nothing was watching.
  - Limit: an unknown kind is a `400` naming the four; REST returns `detail` raw where MCP `security_findings` fences it.
- **`GET /v1/endpoints` profiles one endpoint, by `ip` or `user`.**
  - Effect: dialogs by method and state, INVITE outcomes, REGISTER state, `User-Agent`/`Server` banners, stack fingerprint, private-`Contact` check, RTP streams and recent dialogs.
  - Limit: unlike MCP `describe_endpoint`, it returns strings raw and omits security findings, which `security_findings` serves.
- **`GET /v1/talkers` ranks the busiest participants.**
  - Effect: by `ip`, `ua` or `prefix` (leading digits of the dialed number), with dialogs, messages, INVITEs, answered, failed and share of matched dialogs.
  - Limit: a dialog counts for every participant, so `ip` and `ua` shares sum above 100%.

### Changed

- **`/v1/dialogs` `before` is an exclusive bound (breaking).**
  - Effect: the REST window is half-open `[after, before)`, as MCP `search_by_time` was, so a boundary dialog falls in one window.
  - Do: a client that relied on the inclusive `before` adds a second to its upper bound; `after` stays inclusive.
- **TFPS fields match what `tfps_ctl` emits (breaking).**
  - Effect: `rule` is `reason`; a label's `verdict` is `disposition` (`ignore`, `exempt`, `would-block`, `block`); a released TFPS writes only `block`.
  - Effect: times are epoch seconds, shown as UTC in the TUI; refusals are `local`, `declared` and `kernel`, not `self`, `ignoreip` and `invalid`.
  - Effect: `TfpsStatus` gains `map`, `pairs`, `peers` and `last_checkpoint`, and `openapi.json` follows.
  - Do: a program that keys on the old REST or MCP names moves to the new ones.

## [0.5.176] - 2026-09-16

### Added

- **A DSL `filter` on `GET /v1/dialogs`.**
  - Effect: the dialog list takes the `--filter` language: aliases (`problems`), fields (`from.user == '1001'`) and `payload =~ 'scanner'` over the raw message.
  - Effect: CLI, TUI and REST narrow the same store the same way.
  - Limit: an expression that does not parse is a 400 with a reason, not an unfiltered page.
- **`GET /v1/capabilities`.**
  - Effect: a program learns what this build compiled in and what the operator turned on, including the REST server's runtime opt-ins, before it asks.
  - Effect: the feature list is the one `--version` prints and MCP `server_capabilities` returns.
- **A time window on `GET /v1/dialogs`.**
  - Effect: `after` and `before` RFC 3339 parameters keep the dialogs whose first message falls in that window, as MCP `search_by_time` does.
  - Limit: a timestamp that does not parse is a 400, not an ignored window.
- **`GET /v1/dialogs/{call_id}/correlated`.**
  - Effect: the other legs of a call across a B2BUA, SBC or PBX, each with its strategy and whether it compared identifiers or guessed from timing.
  - Effect: it agrees with MCP `find_correlated`.
- **`GET /v1/dialogs/{call_id}/tree`.**
  - Effect: every leg reachable from a call, with `depth`, `parent_call_id`, `followed` and `heuristic_edges`, as MCP `get_call_tree` walks it.
  - Limit: a timing guess is a leaf; the walk does not search below it.
- **`GET /v1/aggregate` counts dialogs by one dimension.**
  - Effect: `state`, `response_code`, `method`, `from.user`, `to.user`, `ua`, `src.ip`, `dst.ip` or `rtp.codec`, narrowed by an optional DSL `filter`.
  - Effect: `top_n` caps the buckets, and the rest folds into `other_count`, so buckets sum to `total_matched`.
  - Effect: a build with `api` but not `mcp` offers the same dimensions as MCP `aggregate_dialogs`.
- **`GET /v1/dialogs/{call_id}/lint`.**
  - Effect: one dialog's RFC-conformance findings, each with rule, severity, `basis` (`must`, `should`, `interop`, `observation`), RFC section, and observed against required.
  - Effect: the same checks as `--lint` and MCP `lint_dialog`, media-derived rules included.
- **`POST /v1/vcon/validate` checks a caller's vCon against sipnab's schema.**
  - Effect: the verdict is `valid`, `valid-except-documented-deviation` (with `deviations` and `explanations`) or `invalid` with `errors`, as MCP `validate_vcon` gives.
  - Limit: a non-object body is a 400.
- **`GET /v1/timeline` returns call volume in fixed-width buckets.**
  - Effect: buckets align to the epoch, so two captures line up, and empty intervals stay, as in MCP `timeline`.
- **`GET /v1/dialogs/compare` puts two calls side by side.**
  - Effect: state, outcome code, message count and method set, with `differences` naming what differs, as MCP `compare_dialogs` does.
- **`GET /v1/dialogs/tail` returns the dialogs updated since your last poll.**
  - Do: pass the previous `next_cursor` back as `since`.
  - Effect: cursors render UTC as `Z`, not `+00:00`, so a raw `+` cannot decode to a space in the query; MCP `tail_dialogs` shares the rule.
- **`GET /v1/dialogs/rates` returns carrier metrics per group.**
  - Effect: ASR, NER, ACD, post-dial-delay percentiles, MOS p10 and a retransmit rate per value of one dimension, as MCP `group_dialogs` computes.
  - Effect: every figure carries its population, and one the population cannot support is null with the reason, not zero.

## [0.5.175] - 2026-09-15

### Changed

- **One rule decides when sipnab polls a relay for statistics.**
  - Effect: the one-shot CLI ask and the `--relay-stats-interval` poller refuse a relay the run was never given the same way.
  - Effect: nothing polls by default, the interval takes `1..=3600`, and a polled figure carries the label `polled`, distinct from a one-shot `asked`.
- **The site presents relay statistics as a capability.**
  - Effect: the homepage capability table gains a relay-statistics row.
  - Effect: the rtpengine page teaches the three tiers, `relay_reported`, `sipnab_measured` and `endpoint_reported`, none authoritative, with runnable examples.
  - Was: a reader had to find the feature in a flag table.

## [0.5.174] - 2026-09-15

### Added

- **The TUI BPF editor re-scans an offline capture under a new filter.**
  - Effect: in a single-file session (`-I one.pcap`, or a file opened with `O`), `Enter` in the `B` editor re-reads the file and rebuilds the stores.
  - Effect: a re-scan can widen what shows beyond the filter the file was first read with, which a display filter (`F7`) cannot.
  - Limit: sipnab reports a filter that fails to compile and re-reads nothing; multi-file inputs stay validate-only.
  - Was: on a file, the editor only validated.

## [0.5.173] - 2026-09-15

### Added

- **The TUI edits the capture filter at runtime, from the `B` popup.**
  - Effect: type an expression to append to the running filter; `Tab` toggles narrow (AND) or widen (OR), and a live preview shows the composed filter.
  - Effect: appending keeps the tunnel and encapsulation parts of the filter, so tunneled-SIP handling cannot drop by accident.
  - Effect: `Enter` validates without touching the capture, and on a live device, `--cores` included, applies it: `filter changed; applies to new packets`.
  - Limit: if libpcap rejects a filter, the running one stays and the error shows.
  - Limit: for a file source (`-I`) or `--multi-device`, the editor only validates.

### Changed

- **The TUI status bar summarizes the auto-generated default capture filter.**
  - Effect: it shows `default (SIP + RTP, all encapsulations)`; the full expression stays on the startup log line.
  - Effect: an operator's own filter shows verbatim, cut with an ellipsis only when it overflows the row.
  - Effect: the `B` popup's preview scrolls (`↑/↓`, `j/k`, `PgUp/PgDn`, `Home/End`), so a tall filter reads in full.
  - Was: it drew a truncated prefix of the thousand-column expression.

## [0.5.172] - 2026-09-14

### Added

- **Cookbook recipes for relay statistics.**
  - Effect: four recipes answer whether a relay drops packets, holds sessions nobody released, or sees a call as your capture does.
  - Effect: the fourth shows the relay's reported loss, sipnab's measured loss and the far end's RTCP claim as three numbers, none authoritative.
  - Effect: each recipe names the tier a relay figure belongs to, so the relay's count never reads as something sipnab saw.

## [0.5.171] - 2026-09-14

### Added

- **A polled relay counter that steps backwards reads as a probable restart.**
  - Effect: when a cumulative counter or rtpengine's `uptime` decreases, `--relay-stats-interval` marks the series suspect, counted from an unknown start.
  - Limit: it never smooths the counters or reports them as a traffic drop; for rtpproxy, which publishes no uptime, a decrease is the only signal.
  - Was: a relay that restarted mid-run read as an ordinary poll with small numbers.
- **A relay poll that overruns its interval says the cadence slipped.**
  - Effect: a poll whose round trip took longer than the interval warns that the cadence runs slower than requested.
  - Limit: polls run one at a time, so a slow relay slows the cadence and never stacks requests; exactly the interval is not a slip.

### Fixed

- **The CLI reads a relay's per-call refusal as a refusal.**
  - Was: `--relay-stats-call` and `--relay-compare` rendered rtpengine's `Unknown call-id` or `No call-id in message` as statistics named `result` and `error-reason`.
  - Was: `--relay-compare` turned every refusal into "the relay does not hold this call", dropping the reason.
  - Effect: every surface reports a per-call refusal as a refusal, with the relay's verbatim reason, as REST already did.
- **An oversized relay count is a suspect answer, not an absent call.**
  - Was: a per-call `totals.RTP.packets` too large for `u64` read as "the relay does not hold this call" on every compare surface.
  - Effect: `--relay-compare` and its REST, MCP and TUI forms classify it `suspect`, with the relay's digits as received, never truncated.
- **A relay reply with a mismatched cookie is suspect, not unreachable.**
  - Was: sipnab discarded a reply whose cookie did not match the request, then the CLI, REST and TUI showed `unreachable`.
  - Effect: such a reply is `suspect` on all three; every other fetch failure stays `unreachable`, and each request still gets a fresh cookie.

### Security

- **rustls 0.23.45 (RUSTSEC-2026-0285).**
  - Was: rustls 0.23.13 through 0.23.44 accepted TLS 1.3 handshake messages across encryption-level boundaries.
  - Effect: the released `Cargo.lock` and binary carry the patched version.

## [0.5.170] - 2026-09-14

### Added

- **The TUI shows relay statistics.**
  - Effect: `S` opens the `RelayStats` view: global counters from the call list, one call's from its flow, `?` for names, `K` to compare.
  - Effect: `K` sets the relay's per-call count beside this capture's, keeping zero and absent apart; `--relay-stats-interval` re-asks and labels the header `polled`.
  - Effect: it asks off the UI thread and shows the last answer or `not_configured`, `not_permitted`, `unreachable`, `refused` or `suspect`, as every surface does.
  - Effect: lower-case `s` still asks what this capture measured.
- **MCP `relay_stats` and `relay_compare` bring relay statistics to agents.**
  - Effect: `relay_stats` asks the relay's counters, tiered `relay_reported`, globally, for one Call-ID, or with `names_only` for the names it knows.
  - Effect: `relay_compare` sets the relay's per-call RTP count beside sipnab's, with tiers and a word verdict, never a sum or difference.
  - Do: both transmit, so they need `--mcp-allow-relay-query`, a configured relay and a live source, as `query_relay` does.
  - Limit: a relay that declines, such as for a Call-ID it lacks, is a success with its words; an absent side stays absent, never zero.
- **Relay statistics render as JSON under `--json`.**
  - Effect: `--relay-stats`, `--relay-stats-call`, `--relay-stats-list`, `--relay-compare` and the interval poll emit one JSON object, pretty under `--json-pretty`.
  - Effect: it holds the table's figures, each with its tier; refusals stay in their own list with the relay's code.
- **`--relay-stats-interval <SECONDS>` polls a relay's statistics on a timer.**
  - Effect: one transaction per interval on its own thread, so the packet path never waits; each reading says `polled` and names the interval.
  - Limit: nothing polls by default, and it is CLI only, since a poll is a standing instruction to transmit.
  - Limit: it has the same live-source gate as `--relay-stats`.

## [0.5.169] - 2026-09-13

### Added

- **`--relay-compare <CALL-ID>` compares a relay's per-call count with sipnab's.**
  - Effect: it shows the relay's `totals.RTP.packets` (`relay_reported`) beside sipnab's captured RTP count (`sipnab_measured`), with a word verdict, never a sum.
  - Effect: a note explains the gap: a lower count points at `capture_health`, a higher one names the relay hairpin a two-sided capture counts twice.
  - Limit: a call the relay does not hold, or one with no captured RTP, is absent, never a zero; it runs after capture ends.
  - Limit: it has the same live-source gate as `--relay-stats`.
- **`--relay-stats-list` lists which statistics a relay knows.**
  - Effect: names only, no values, as the relay enumerates them (for rtpengine, the keys of a `statistics` reply), never from a table in sipnab.
  - Effect: the header says how sipnab determined the set.
  - Limit: it has the same live-source gate as `--relay-stats`.
- **`--relay-stats-call <CALL-ID>` shows one call's relay statistics.**
  - Effect: the relay's per-stream and per-SSRC packet and byte counts and RTP and RTCP totals, tiered `relay_reported`, under a header naming the call.
  - Limit: a relay that does not hold the call answers in its own words; same live-source gate as `--relay-stats`.
- **`--relay-stats` asks a relay for its own statistics.**
  - Do: it needs `--rtpengine-control <addr>` and a live source.
  - Effect: sipnab tiers every counter of the relay's `statistics` as `relay_reported`, under a header naming the relay, the moment asked and the tier.
  - Limit: a file-backed run says why it does not ask (`not_permitted`); a run with no relay says to name one (`not_configured`).

### Fixed

- **Homepage section introductions pass the WCAG contrast check.**
  - Was: inline links in two introductions were 1.79:1 against dimmed text, where WCAG 1.4.1 wants 3:1 for a link told apart by color.
  - Effect: all three section introductions underline their links.
- **Six homepage claims were wrong.**
  - Was: the MCP row said 32 tools, 27 read-only; the server registers 66, 54 read-only and twelve that write.
  - Was: the eBPF row said released binaries lack `bpf`, which the Linux gnu tarballs and `.deb` and `.rpm` packages carry.
  - Was: "One static musl binary, zero dependencies", though most Linux hosts get the glibc build needing libpcap, and macOS a Mach-O binary.
  - Was: 33 filter fields and seven operators, where there are 32 and eight; the TUI demo named `o` to open a capture, not `O`.
  - Was: WASM plugins and vCon export rows advertised what the static musl binary, the one the hero named, does not carry.
- **The filter documentation describes `in_subnet`.**
  - Effect: `docs/filter-dsl.md` says it matches addresses against a CIDR block, by the same rule as `--hep-allow`.
- **The homepage no longer claims memory safety the build does not enforce.**
  - Was: "Memory-safe by construction" sat beside 88 `unsafe` blocks and no `forbid(unsafe_code)`.
  - Effect: the row states the count, says every block is FFI at the OS boundary, and that the build rejects a block without its soundness argument.
- **The homepage reads without assumed context.**
  - Effect: "No install required" names its button, and demo panels say which interface they show.
  - Effect: the page says what sipnab is not: you run it, you do not operate it.
  - Effect: the demo wall opens by saying what every block is, and the first panel names its two commands before its findings.
  - Effect: for dashboards and months of history, the page points to Homer.

## [0.5.168] - 2026-09-12

### Added

- **A provenance pointer can name bytes within a frame.**
  - Effect: a pointer may end in a range, `+start-end` after the digest, and sipnab reads that form back.
  - Effect: a lint finding narrows its pointer to the bytes it observed when that text sits in exactly one place in the message.
  - Limit: a malformed range refuses the whole pointer rather than widening to the frame; every older pointer form reads unchanged.
- **`--mcp-evidence-ring <MIB>` lets an agent follow a pointer into a live capture.**
  - Effect: the ring keeps recent raw frames from sources nothing can read twice, a device or a HEP listener, which sipnab refused before.
  - Effect: a miss says which kind: the ring dropped the frame, has not reached that ordinal, or keeps nothing for that source.
  - Limit: an answered frame carries the label `retained`, not resolved, since no second reader can confirm it; the ring is off unless asked.
  - Docs: [CLI reference](docs/cli-reference.md).

## [0.5.167] - 2026-09-11

### Changed

- **RTCP reception reports and XR VoIP Metrics blocks name the frame they arrived in.**
  - Effect: each carries a pointer with its source and ordinal; a capture file adds a digest and `verifiable: true`, a device or HEP listener neither.
  - Limit: breaking for library callers: `StreamStore::process_rtcp` takes a third argument, and `RemoteReceptionReport` and `RemoteVoipMetrics` each gain a public field.
- **A parsed SIP header names the bytes it came from.**
  - Effect: one line with no colon no longer costs a whole message its header byte ranges in decoded evidence.
  - Effect: a folded header spans every continuation line; `ranges_unavailable` counts headers that came from no bytes.
  - Limit: breaking for library callers: `SipHeader` gains `line_span`; code building one by hand passes `line_span: None`.

### Fixed

- **sipnab.com serves again after its origin certificate expired.**
  - Was: on 2026-09-11 at 14:10 UTC the origin certificate expired, and every visitor got a 526.
  - Was: `website/static/CNAME` named `www.sipnab.com` while GitHub Pages served the apex, so each deploy dropped the certificate.
  - Effect: the two names agree, and a daily job watches both the edge and the origin certificates.
- **A media stream the peers rejected no longer becomes a media endpoint.**
  - Was: a port of zero ([RFC 3264](https://www.rfc-editor.org/rfc/rfc3264.html)), a rejected, ended or unwanted stream, registered an endpoint, so a call that declined video carried one.
  - Effect: sipnab still parses the rejected description as evidence of the rejection, but links no stream to it.

## [0.5.166] - 2026-09-11

### Added

- **`--seccomp enforce` refuses every system call outside a derived allowlist.**
  - Effect: a call the list does not carry ends the process, and the kernel log records its number.
  - Do: produce the list with `scripts/derive-seccomp-allowlist.sh` on the host that runs the capture, and pass it in `SIPNAB_SECCOMP_ALLOWLIST`.
  - Limit: no list ships in the binary and the mode refuses without one, since a list derived on one host killed the process on another.
  - Limit: default off.
- **`scripts/derive-seccomp-allowlist.sh` measures the syscalls sipnab makes.**
  - Effect: it runs the run shapes, streams the kernel records and returns a verdict: `SETTLED`, never `COMPLETE`.
  - Limit: it refuses a log the kernel dropped records in, a log with no records, and a union still growing at the last shape.

### Fixed

- **`--seccomp log` names the two ways its kernel log loses records.**
  - Was: with no audit daemon, the rate-limited ring buffer dropped records, reported only as `kauditd_printk_skb: N callbacks suppressed`.
  - Was: the buffer also wraps silently, so a log read after a twenty-second capture held 12 distinct syscalls where streaming held 21.
  - Effect: the help and the startup line name both losses, say which is silent, and say to stream the records rather than read them afterwards.

## [0.5.165] - 2026-09-11

### Added

- **`--seccomp log` records every system call sipnab makes, and allows every one.**
  - Effect: a seccomp filter whose only action is `SECCOMP_RET_LOG`, synchronized across every thread, the libpcap thread included, to derive an allowlist from evidence.
  - Limit: it denies and protects nothing, and the help, the startup line and the status say so.
  - Do: `auditctl -s` prints the audit daemon's pid; with one the records are in `ausearch -m SECCOMP`, with pid 0 in `dmesg`.
  - Do: point it at a bounded offline run; a live capture emits one record per received packet.

### Fixed

- **The DTLS detector applies both length rules before it consumes a datagram.**
  - Was: it checked a content type and a version only, so a datagram whose first three bytes read that way left the analysis.
  - Effect: a record must fit the datagram ([RFC 6347](https://www.rfc-editor.org/rfc/rfc6347.html)) within the TLS 1.2 bound of 2^14 + 2048 ([RFC 5246](https://www.rfc-editor.org/rfc/rfc5246.html)).
- **The RTCP padding rule of 0.5.164 reaches the capture path.**
  - Was: it landed on a function the capture path never calls, so on a muxed port sipnab still accepted compounds [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html) forbids.
  - Effect: operators of 0.5.164 have the classifier its release note described from this release on.

## [0.5.164] - 2026-09-10

### Added

- **`--sandbox` bounds which files a capture can reach, using Landlock.**
  - Effect: with `--sandbox best-effort`, a read or write outside the input set, output directory, keylog and crash directory returns `EACCES`.
  - Effect: `--sandbox required` refuses to capture when no sandbox is in force; default off, so no existing run changes.
  - Limit: sockets are not bounded, and the startup line says so; Landlock's network rules reach TCP bind and connect only.
  - Limit: nothing here ends a run; a kernel without Landlock degrades to a warning, unless `required` says otherwise.
- **The install page says which capture backends each artifact can reach.**
  - Effect: the static musl tarballs embed libpcap 1.10.6 with the netmap module; gnu tarballs, packages and the Docker image link the host's libpcap.
  - Limit: whether `--device netmap:eth0` works depends on that libpcap; Debian builds it without the module.
  - Effect: the release refuses to publish a musl artifact whose embedded libpcap lost the module.

### Fixed

- **sipnab refuses a HEP datagram with an impossible length by naming the length.**
  - Was: sipnab refused a total-length field below six, which cannot be true, as lacking a source address, pointing operators at the wrong field.
  - Effect: the refusal names the length, and sipnab refuses a packet carrying no chunks at all the same way.
- **The TLS record walk refuses zero-length fragments both RFCs forbid.**
  - Was: it accepted a zero-length Handshake, Alert or ChangeCipherSpec fragment, which no conformant peer emits.
  - Effect: the walk stops at a forbidden record rather than skipping it; Application Data stays exempt, as both RFCs permit.
- **The WebSocket detector refuses a length encoding [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) forbids.**
  - Was: a two-byte length below 126, or an eight-byte length two bytes could hold, read as a frame, though the RFC requires the shortest form.
  - Effect: the detector and the frame decoder read one rule, so neither accepts what the other refuses.
- **The RTCP classifier applies the padding rule RFC 3550 states as a MUST.**
  - Effect: a first sub-packet that does not fill the datagram cannot carry the padding bit, since padding only appears on a compound's last packet.
  - Limit: a lone packet that fills the datagram is the last one, and may still pad.
- **The LLMNR detector checks two query rules of [RFC 4795](https://www.rfc-editor.org/rfc/rfc4795.html).**
  - Was: it accepted a query with a nonzero RCODE or the truncation bit set, though the port was the only other evidence.
  - Limit: both checks apply to queries only: a responder sets RCODE, and the RFC forbids truncation only on queries.
- **The STUN decoder refuses a message length [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html) says never occurs.**
  - Was: it accepted a length whose last two bits were not zero; the decoder shares ports with RTP and once claimed a GTPv2-C datagram.
  - Effect: two more bits of collision resistance, taken from the specification.

## [0.5.163] - 2026-09-10

### Added

- **The TUI shows the wideband MOS for AMR-WB streams.**
  - Was: REST and MCP carried `MOS_CQEW` (ITU-T G.107.1), while the stream-detail pane showed the narrowband `MOS_CQE`, which cannot score a wideband codec.
  - Effect: the pane carries a `MOS_CQEW` row naming the scale, the mode and the listening context.
  - Limit: no quality band or color, since the bands calibrate against the narrowband scale.
  - Effect: a stream nobody attempted to score gets no row; one sipnab cannot score says why in words.

## [0.5.162] - 2026-09-10

### Fixed

- **The eBPF uprobe backend loads on a current kernel again.**
  - Was: on every release artifact that ships it, `--uprobe-backend bpf` failed with `verifier rejected the uprobe: BPF_PROG_LOAD returned Permission denied`.
  - Was: a newer nightly compiler spilled the clamped read length to the stack, and the verifier lost its range (`R2 unbounded memory access`).
  - Effect: a mask against a constant sits right before the read, where the verifier checks it; the object now attaches on both compilers tried.
  - Limit: sipnab now truncates a write of exactly `MAX_PAYLOAD` by one byte and flags it; before, it copied that write whole with no flag.

### Changed

- **The toolchain moves to Rust 1.98.1.**
  - Effect: three hand-written routines become standard-library calls; no behavior changes in any case.

## [0.5.161] - 2026-09-09

### Added

- **sipnab reads which AMR mode a sender actually used, off the RTP payload header.**
  - Effect: `GET /v1/streams` and the MCP stream surfaces carry `amr_mode_kbps`, present only when every readable frame used the same mode.
  - Effect: `amr_modes_observed` counts the distinct modes; both keys absent means sipnab could not read the payloads.
  - Limit: sipnab refuses interleaving, never counts comfort noise as a mode, and pins no packing for an endpoint seen with no SDP.
  - Docs: [RFC 4867](https://www.rfc-editor.org/rfc/rfc4867.html) defines the payload header; sipnab reads both its octet-aligned and bandwidth-efficient forms.
- **A cookbook recipe, 7i, reads a capture eCapture wrote, with no sipnab configuration.**
  - Effect: `ecapture tls -m pcap` embeds the master secrets in a pcapng Decryption Secrets Block, so `sipnab -I file.pcapng` decrypts with no `--keylog`.
- **A troubleshooting section covers encrypted SIP that does not decrypt.**
  - Effect: it starts from the line `TLS decryption active:`, and covers the two silent keylog-pipe failures by symptom.

### Changed

- **The benchmarks page and the throughput gate measure one binary.**
  - Effect: 0.5.160 measured 1.05M packets per second at one core, 2.63M at two, **3.56M** at four, 3.13M at eight.
  - Effect: figures are the lowest of three replicates, so a re-run of the harness meets or beats them.
  - Was: the page said eight cores beat four; four is the peak in every replicate.
- **`ecapture tls -m pcap` is no longer described as emitting plaintext.**
  - Effect: cookbook 7e says it writes the real encrypted frames with the secrets embedded.
- **Advertised MCP tool schemas use a spelling every client can read.**
  - Was: input schemas wrote an optional field's `type` as an array, which several clients drop or refuse, so the agent lost the tool.
  - Effect: input schemas collapse those unions; three fields with no type now say `type: object`.
  - Limit: output schemas keep the union, since sipnab writes an explicit `null` for an absent optional field.

### Fixed

- **The OpenAPI document describes the `dialog_assertion` stream field.**
  - Was: `GET /v1/streams` served it, and the schema did not list it.

## [0.5.160] - 2026-09-09

### Added

- **`diagnosis.amplitude` finds dead air and hard clipping in decoded call audio.**
  - Was: a gateway sending full-rate frames of digital silence passed every check, with zero loss, zero jitter and a grounded 4.36 MOS.
  - Effect: on every surface a media diagnosis reaches, it reports dead-air spans below -60 dBFS (100 ms windows, one second or longer).
  - Effect: it reports hard-clip runs of three or more samples at 99% of the codec's full scale, read off the decode tables.
  - Effect: every threshold travels in the payload beside its numbers; these are amplitude measurements, not quality scores.
  - Limit: it needs `--retain-audio`; an absent object means not measured, never "checked, and fine".
- **Each quality-trend interval carries a score and a verdict.**
  - Effect: each interval now has `mos`, `r_factor`, `verdict` and `mos_grounded`, scored with the stream's own path delay, like the headline.
  - Effect: `verdict` is `acceptable` at R 70 or above (ITU-T G.107), `degraded` below, or `not_scorable` for a codec with no impairment value.
  - Do: `--quality-interval` and `[limits] quality_interval_secs` take 1 to 300 seconds.
  - Effect: retention is one hour of history at any interval, so a finer interval costs memory, never history.
  - Effect: the browser analyzer and the stream-detail pane use the same scorer as the exports.
- **The MCP tool `find_in_captures` asks which capture files hold a call.**
  - Effect: it sweeps the files with the filter applied, in scratch stores, and leaves the loaded capture untouched.
  - Do: read `complete` before believing an empty result; it is true only when the sweep read every candidate.
  - Effect: `unreadable` names each file it could not open, with the reason.
  - Limit: `max_files` and `deadline_ms` bound the sweep, checked before each file; it has no cancel.
- **`capture_status` reports an Asterisk Manager Interface login seen in the clear.**
  - Effect: it matches the AMI banner and the `Action: login` line on any TCP port, not only 5038.
  - Effect: the `Secret:` line becomes a boolean; the finding echoes the username, bounded.
  - Limit: sightings aggregate per address pair; it is a detector, not an AMI decoder.
- **A private `Contact` the registrar did not rewrite is now a finding.**
  - Effect: `diagnose_registration` reports the observation; `describe_endpoint` reports `observation`, `verdict`, `requests_to_contact`, `requests_to_source` and `is_finding`.
  - Effect: any request the registrar sent to the private host is a finding, tied by the registered AoR.
  - Limit: no later request is `no-later-requests`, never `rewritten`.
- **`describe_endpoint` reports which signaling stack built an endpoint's requests.**
  - Effect: a `stack` block holds `branch_cookie`, `branch_shape`, `tag_shape` and `callid_has_host`, with `inference`, `confidence` and the `requests_read` denominator.
  - Limit: the inference names a library (`z9hG4bKPj` is pjproject's), never a product; `mixed` says one address's requests disagree.
  - Limit: it reads requests only, since a response echoes the request's branch, tag and Call-ID.

### Changed

- **The published binary-size ceiling moves from 15 MB to 16 MB.**
  - Effect: this version's x86_64-musl binary is 15,747,848 bytes, 19,208 over the 15 MB the homepage advertised.
- **`--retain-audio` no longer requires `--mcp`.**
  - Effect: `--call-report` and `--json-dialogs` read the retained buffers for the amplitude measurement.
  - Limit: retention stays opt-in, and `--mcp` alone never arms it.

## [0.5.159] - 2026-09-08

### Added

- **A `termination` block says why a call ended.**
  - Effect: `triage_call`, `get_dialog_report`, `GET /v1/dialogs/{call_id}/report` and `--call-report` carry `cause_code`, `cause_text`, `protocol`, `source_header` and `frame_ref`.
  - Effect: a [RFC 3326](https://www.rfc-editor.org/rfc/rfc3326.html) `Reason` on a `BYE` or `CANCEL` counts; sipnab reads the last message that names a cause.
  - Effect: the non-`SIP` value wins when both appear; Asterisk's `X-Asterisk-HangupCauseCode` and `X-Asterisk-HangupCause` read as one cause.
  - Limit: `termination` is a fact, not a fault: it sits beside `verdict` and never moves it.
- **`extension_headers` carries every header outside the fixed field list.**
  - Effect: `get_message`, `get_dialog`, `--json` and `-N --json` carry each such header in wire form (`"Name: value"`), in wire order, duplicates kept.
  - Was: vendor, carrier and SBC headers such as `Reason`, `Diversion` and `P-Asserted-Identity` reached no surface.
- **Config values in `sipnab.toml` may name an environment variable as `${NAME}`.**
  - Effect: sipnab expands it when it reads the file, so `${SUDO_USER}` can name the invoking user's directory under `sudo`.
  - Limit: an unset variable is an error, not an empty expansion; a bare `$NAME` stays literal, and `$$` is a literal `$`.
  - Limit: sipnab never rescans what a variable expands to.

### Changed

- **`--uprobe-flavor` is the flag's spelling; `--uprobe-flavour` stays as an alias.**
  - Effect: identifiers now use US spelling; the `flavours` MCP wire key also stays, since serde ignores an unknown key in silence.

### Fixed

- **A recorded call's report passes schema validation.**
  - Was: `call_report.schema.json` (`additionalProperties: false`) never declared `siprec`, so a consumer validating a SIPREC call's report rejected it whole.
- **A redacted vCon no longer publishes the proxy chain in `Via`.**
  - Was: `Via`, unlike `Path`, `Route`, `Record-Route` and `Service-Route`, fell through to a free-text sweep that misses hostnames.
  - Effect: its sent-by, `received` and `maddr` now go through the host rule; `branch` stays, as the transaction handle.
  - Docs: [RFC 3261 section 20.42](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.42) gives `Via` a different shape from a name-addr.
- **The export filter removes a credential written as a header line.**
  - Was: it removed only JSON entries whose key was `Authorization`; it now also filters a string that is that header line.
- **The E-model no longer scores impossible loss values as perfect.**
  - Was: `loss_pct` of exactly -10 returned R 100.0, and a NaN reached the MOS outside the documented `[1.0, 4.5]`.
  - Effect: one admissible range now guards the narrowband and wideband models.
- **Browser and TUI Mermaid diagrams go through the one capped generator.**
  - Was: the browser renderer refuses a diagram over `maxEdges: 500`, so a long SUBSCRIBE/NOTIFY dialog rendered as nothing.
  - Effect: both declare every participant and carry timestamps, PDD, SDP direction and retransmission counts as `Note` lines.
  - Effect: IPv6 participants are in brackets, so two endpoints differing only in port no longer merge.
- **The WASM plugin ABI documents the three exports the host resolves.**
  - Was: the docs listed four; the host never called `sipnab_dealloc`.

## [0.5.158] - 2026-09-08

### Fixed

- **`in_subnet` accepts the addresses the HEP allowlist accepts.**
  - Was: `--hep-allow 198.51.100.0/24` admitted `::ffff:198.51.100.7`, which `src.ip in_subnet '198.51.100.0/24'` refused.
  - Effect: both read one rule: an IPv4-mapped address is IPv4 ([RFC 4291 section 2.5.5.2](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.5.2)), and a bare address is a host route.
  - Limit: the uprobe backend yields mapped addresses for a proxy bound to `[::]`.
- **The load-bearing verdict sees the control-group memory limit sipnab runs under.**
  - Was: it read only `memory.max` at the v2 root, so a `MemoryMax=` unit, a container or a v1 system showed the whole machine.
  - Effect: the probe walks this process's own control group to the root, takes the tightest limit, then falls back to v1.
  - Effect: `memory_available_bytes` comes from the same limit, no longer from `/proc/meminfo`.
- **`--api /metrics` and `--metrics` publish the same exposition.**
  - Was: one lowercased the dialog-state label, so the `contrib/` dashboards' "Active Dialogs" panel read empty against `--metrics`.
  - Was: five metrics differed between them, including `sipnab_rtp_streams_total` and the four quality histograms.
- **The shipped alert rules no longer page on conformant post-dial delay.**
  - Was: `contrib/prometheus/sipnab-alerts.yml` fired at PDD > 5 s, ITU-T E.721 Table 2's toll mean target.
  - Effect: it warns at 6.0 s and pages at 11.0 s, the E.721 95% figures, matching the code's threshold.
- **`[limits] max_tracked_peers` bounds the REST rate limiter.**
  - Was: REST carried its own limiter, whose bucket map had no bound against a spoofed-source flood.
- **The starter config names the paths sipnab reads.**
  - Was: `contrib/sipnabrc.example` advertised `./sipnab.toml` first and omitted `/etc/sipnab/sipnab.toml`.
- **`limit=0` means the default page on every REST route.**
  - Was: two routes answered it with an empty page, which read as "there is nothing here".

## [0.5.157] - 2026-09-07

### Added

- **The TUI asks before quitting.**
  - Effect: `Esc` and the quit key open a "Quit sipnab?" dialog: `Y` or Enter quits, `N`/`Esc`/`q` returns, any other key leaves it open.
  - Was: `Esc`, which means "go back" in every other view, ended the session from the call list.
  - Limit: `Ctrl-C` still quits immediately, also while the dialog is open.
  - Credit: Reported by liwangob ([@WangKLi](https://github.com/WangKLi)) (#283).

## [0.5.156] - 2026-09-07

### Added

- **`runtime_stats` over MCP and `GET /v1/runtime` over REST report sipnab's own health.**
  - Effect: resident and virtual size, threads, descriptors and CPU time, and the share of the host, with `cgroup` and `memory.max` inside a container.
  - Effect: `impact.significant` is a verdict with its threshold stated; an absent field means not readable on this platform, never zero.
  - Effect: interface statistics from `/sys/class/net` beside `ps_recv`/`ps_drop`/`ps_ifdrop` separate NIC drops from sipnab falling behind.
  - Effect: store occupancy shows beside each cap, such as `dialogs.used` and `capacity`.
  - Do: pass `sample_seconds` for rates by method; the reply carries the window applied, and REST clamps it to its request timeout.
- **Streams publish the E-model R-factor beside the MOS.**
  - Effect: `r_factor` carries the same grounding flags as the MOS, from the same derivation, so the two scales cannot disagree.
- **The filter operator `in_subnet` compares addresses against a CIDR prefix.**
  - Effect: it handles prefixes that are not octet-aligned, such as a `/22`, and IPv6 in any written form.
  - Limit: malformed input matches nothing, and the IPv4 and IPv6 families never cross.

### Fixed

- **The docs state the Prometheus metric count the exposition emits: 32.**
  - Was: a changelog entry, two operator pages, a tool description and a module doc said 42 metric families.
- **`--redact` no longer leaks the real URI after an escaped quote in a display name.**
  - Was: a display name ending in `\"` ([RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1)) left `From`/`To`/`Contact` in clear, with E.164 numbers and hostnames.
  - Was: a `;` inside a quoted parameter value, such as `+sip.instance` or `maddr`, split it, and its tail went out verbatim.
  - Effect: all three paths use one scanner that honors quoted strings.
- **`calls_per_second` counts calls, not store occupancy.**
  - Was: it read how many dialogs the store held, so a saturated store answered `0.0/s`.
  - Effect: a cumulative opened-per-method counter drives it, and a method whose dialogs have all gone keeps its row.
- **`runtime_stats` and `GET /v1/runtime` report the real capture queue depth.**
  - Was: both reported `capture_queue_depth_packets: 0` on a saturated pipeline, while `/metrics` reported the truth.
  - Effect: the fields are optional and absent where no meter exists, never zero.
- **The OpenAPI schema for `GET /v1/runtime` includes `rates`.**
  - Was: a generated client dropped the field the route's own description tells callers to ask for.
- **The MCP tool `render_ladder` returns a Mermaid ladder, not tables.**
  - Effect: a `sequenceDiagram` with `autonumber`, positional participant ids, and a message cap stated inside the diagram.

## [0.5.155] - 2026-09-06

### Fixed

- **`--redact` redacts every value of a comma-separated header.**
  - Was: it returned everything after the first comma verbatim, so a two-value `P-Asserted-Identity` left an E.164 number and core hostnames in clear.
  - Effect: splitting is quote and bracket aware, since [RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1) puts `,` inside `qdtext`.
  - Docs: the list forms are in [RFC 3325 section 9.1](https://www.rfc-editor.org/rfc/rfc3325.html#section-9.1), [RFC 3327 section 4](https://www.rfc-editor.org/rfc/rfc3327.html#section-4) and [RFC 7044 section 5](https://www.rfc-editor.org/rfc/rfc7044.html#section-5).
  - Docs: and in [RFC 3261 section 20.10](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.10) and [RFC 3261 section 20.30](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.30).
- **The redactor reads `P-Charging-Vector` with the shared parser.**
  - Was: a second parser tore `icid-value="aaa;SECRET"` in half and emitted the tail in clear.
  - Was: a quoted value after legal whitespace also lost its mandatory quotes.
- **A conformant `m=video 49170/2` no longer adds facts to another stream.**
  - Was: [RFC 8866 section 5.14](https://www.rfc-editor.org/rfc/rfc8866.html#section-5.14)'s port-count form failed to parse, so its attributes landed on the previous audio stream.
- **Session-level SDP direction attributes apply to the media.**
  - Was: sipnab dropped them, so an [RFC 3264 section 6.1](https://www.rfc-editor.org/rfc/rfc3264.html#section-6.1) violation fired only when written at media level.
  - Docs: [RFC 8866 section 6.7](https://www.rfc-editor.org/rfc/rfc8866.html#section-6.7) makes the session value the default for media that declare none.
- **A `Contact` URI parameter no longer reads as the binding lifetime.**
  - Was: `<sip:alice@host;expires=60>;expires=3600` reported "Registration granted 60s against 3600s requested".
  - Docs: [section 10.2.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-10.2.1.1) puts the lifetime on the header parameter.
- **A caller can no longer choose the dialog identifier through a display name.**
  - Was: a display name of `"A>;tag=decoy"` supplied the From tag, half the dialog ID under [RFC 3261 section 12.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-12.1.1).
  - Effect: `; tag = x` and `;TAG=`, both conformant, now read too.
- **sipnab keeps a response with an empty Reason-Phrase.**
  - Was: trimming destroyed the required trailing space, and the response vanished, though [RFC 4475 section 3.1.1.13](https://www.rfc-editor.org/rfc/rfc4475.html#section-3.1.1.13) says to accept it.
- **A comma-combined `Via` yields the top hop's branch.**
  - Was: retransmission, scanner, registration-flood and digest-leak detection and three lint rules read a later hop's branch.
- **A sender can no longer spoof the remote half of `Session-ID`.**
  - Was: a case-sensitive match on `remote` and a quote-unaware split let one appended parameter overwrite it, breaking B2BUA correlation.
  - Effect: a duplicate takes the first, per [RFC 7989 section 5](https://www.rfc-editor.org/rfc/rfc7989.html#section-5).
- **sipnab reads every `Identity` header.**
  - Was: only the first, though [RFC 8224 section 4](https://www.rfc-editor.org/rfc/rfc8224.html#section-4) permits more and an [RFC 8946](https://www.rfc-editor.org/rfc/rfc8946.html) diverted call carries two.
  - Effect: an unparseable token is a warning carried in the result.
- **[RFC 3611 section 4.7](https://www.rfc-editor.org/rfc/rfc3611.html#section-4.7) jitter-buffer fields read from the right octets.**
  - Was: sipnab read each field two octets early, so each held its predecessor's value and JB abs max was never read.
- **sipnab strips [RFC 3550 section 5.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1) RTP padding.**
  - Was: padding octets counted into the bitrate and went out as audio samples.
- **A truncated RTCP packet no longer becomes a phantom RTP stream.**
  - Was: a snaplen-truncated XR (207) fell through, and its block header read as an SSRC.
  - Docs: [RFC 3551 section 6](https://www.rfc-editor.org/rfc/rfc3551.html#section-6) leaves payload types 64-95 unassigned so RTCP types 192-223 stay distinguishable.
- **sipnab counts each DTMF keypress once.**
  - Was: the three end packets [RFC 4733 section 2.5.1.4](https://www.rfc-editor.org/rfc/rfc4733.html#section-2.5.1.4) requires counted three times.
  - Effect: SSRC, RTP timestamp and event code together identify one event.
- **Trailing octets no longer break a STUN fingerprint check.**
  - Was: sipnab measured from the datagram rather than the message, and a duplicate attribute took the last.
  - Effect: the first wins, per [RFC 8489 section 14](https://www.rfc-editor.org/rfc/rfc8489.html#section-14).
- **TURN channel numbers use the [RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html) range.**
  - Was: sipnab used [RFC 5766](https://www.rfc-editor.org/rfc/rfc5766.html)'s; Table 3 of RFC 8656 reserves `0x5000-0xFFFF`.
  - Effect: the accidental-match rate falls to a quarter.
- **GTPv2-C control traffic no longer reads as an RTP stream with a confident MOS.**
  - Effect: a ChannelData header and a GTPv2-C header share a shape, so the port separates them.
- **The browser analyzer's Mermaid export escapes its labels.**
  - Was: it put the sender-written reason phrase straight into the diagram source.
  - Effect: the escaper also escapes `%`, since `%%` opens a Mermaid comment.
- **`security.fraud_destination` and `theme.status_bg` no longer warn on start.**
  - Was: setting them worked and logged `Unknown config key`.
- **Status 437 carries the reason phrase Unsupported Credential.**
  - Effect: [RFC 8224 section 6.2.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2.2) renamed it.
- **An empty inline secret no longer authenticates a peer that presents an empty one.**
  - Was: `--hep-auth ""` satisfied the non-loopback bind policy and then matched an empty presented secret.
  - Effect: inline and file secrets read one rule: an empty or whitespace-only value is a hard error naming the flag.
  - Effect: sipnab trims inline values like file contents, so moving a secret into a file keeps it.
  - Effect: `--metrics-auth` shares the resolver and the fix.

## [0.5.154] - 2026-09-06

### Fixed

- **A HEP allowlist accepts IPv4 agents reaching a dual-stack listener.**
  - Was: `--hep-listen [::]:9060` sees IPv4 peers as `::ffff:a.b.c.d`, so `--hep-allow 198.51.100.0/24` matched nothing.
  - Effect: an IPv4-mapped address matches an IPv4 range; a range written in the mapped form stays IPv6.

## [0.5.153] - 2026-09-06

### Fixed

- **SIPREC stream ownership survives empty and self-closing `<send>` entries.**
  - Was: one `<send></send>` in a participant's list discarded every stream after it, so the participant owned fewer streams than the SRC said.
  - Was: a self-closing `<send/>` reported the literal `<send>s1` as a stream identifier.
  - Effect: sipnab skips empty and self-closing entries and reads on; `<sendonly>` never matches `<send>`.

## [0.5.152] - 2026-09-05

### Added

- **`--call-report` shows SIPREC recording details.**
  - Effect: the report names the recording session and mode, the participants, and each stream's label resolved to the party that sends it.
  - Effect: it resolves parties by AOR, not by participant UUID.
- **A recipe reads a recorded call, and the HEP quick-reference shows TCP and TLS.**
  - Effect: recipe "See who is on a recorded call" shows what `--call-report` prints for a SIPREC call and what its fields mean.

### Fixed

- **The README describes HEP over TCP and TLS, and SIPREC.**
  - Was: "send/receive Homer Encapsulation Protocol" had been wrong since 0.5.150 added TCP and TLS, and the feature list omitted SIPREC.

## [0.5.151] - 2026-09-05

### Added

- **SIPREC metadata reaches MCP, REST, the ladder and the JSON.**
  - Effect: the new MCP tool `siprec_metadata` takes a `call_id` and returns the recording session, mode, participants with AOR and display name, and streams.
  - Effect: each stream names its `m=` line and its sending participant; `GET /v1/dialogs/{id}` and a recorded dialog's JSON carry the same `siprec` block.
  - Effect: the call-flow ladder annotates a SIPREC INVITE with the parties under recording, even with SDP display off.
  - Limit: `recorded: false` means no SIPREC reached the capture point; sipnab reads SIPREC and does not act as an SRC or SRS.

### Fixed

- **The store keeps SIPREC metadata on the INVITE that opens a dialog.**
  - Was: the store dropped it on the dialog-creating INVITE, where an SRC puts it, so a live capture never filled the field.
- **sipnab reads the SIPREC metadata a real SRC sends.**
  - Was: the parser expected a nested shape; OpenSIPS's `siprec` module writes `<participant>` and `<stream>` beside `<session>`, with `aor` on `<nameID>`.
  - Was: `mode` was `None` on every call, since [RFC 7866 section 7](https://www.rfc-editor.org/rfc/rfc7866.html#section-7) names it `<datamode>`.
  - Effect: stream ownership comes from `<participantstreamassoc>`: its `<send>` children are the streams a participant sends; `<recv>` are not ownership.
  - Docs: [RFC 7866](https://www.rfc-editor.org/rfc/rfc7866.html) defines `application/rs-metadata+xml`.

## [0.5.150] - 2026-09-04

### Added

- **HEP runs over TCP and TLS, on both the sending and the listening side.**
  - Do: `--hep-send-transport udp|tcp|tls` and `--hep-listen-transport udp|tcp|tls` name each side's transport; both default to `udp`.
  - Effect: one process can receive on `-L` and forward on `-H` over different transports, as recipe "Run sipnab as a HEP relay" does.
  - Limit: a `tcp` or `tls` listener reads HEP v3 only, since v2 declares no total length; a peer sending anything else loses its connection.
  - Effect: the listener serves several agents at once; the sender reconnects once per packet after a collector restart and sets `TCP_NODELAY`.
- **`--hep-tls-ca`, `--hep-tls-cert` and `--hep-tls-key` configure HEP over TLS.**
  - Effect: the sender verifies the collector against `--hep-tls-ca`, which replaces the trust store, or the host's CA bundle when the run names none.
  - Effect: the listener presents `--hep-tls-cert`/`--hep-tls-key` and refuses a private key other users can read.
  - Effect: the handshake completes at dial, not on the first packet; an unreadable or empty CA file is an error.
  - Limit: `--hep-allow` still means the connection's source address; the listener asks agents for no certificate of their own.
- **sipnab refuses at startup a transport or TLS flag for a side the run lacks.**
  - Was: `--hep-tls-ca` on a plaintext sender would have run with the packets in the clear.
  - Effect: each refusal names the flag value that would make the flag live.

### Changed

- **The published binary-size ceiling moves from 14 MB to 15 MB.**
  - Effect: `rustls` in the `hep` feature took the stripped x86_64 musl binary to 15,481,608 bytes (14.76 MiB).

## [0.5.149] - 2026-09-03

### Fixed

- **The documentation no longer instructs a `tfps_ctl` command no released TFPS has.**
  - Was: the 0.5.148 example piped findings into `tfps_ctl ingest`, and tool descriptions promised JSON, both from a TFPS branch nobody merged.
  - Effect: each TFPS surface says which peer capability it waits for.

## [0.5.148] - 2026-09-03

### Added

- **`--evidence-out` writes every finding that names a source as JSON Lines.**
  - Effect: a golden fixture fixes the shape, for any reader; sipnab still bans nothing.
  - Limit: the sink opens at start, so a path sipnab cannot write is an error before the first packet.
  - Limit: a HEP-carried finding publishes nothing without `--hep-allow-kill`, as for the jail log.
- **Six MCP tools and six REST routes read and relay TFPS decisions.**
  - Effect: `tfps_status`, `tfps_banned`, `tfps_dropped` and `tfps_labels` read what the toll-fraud prevention system knows.
  - Effect: `tfps_ban` and `tfps_unban` relay an operator's decision; a refusal (`self`, `ignoreip`, `not-blocked`, `invalid`) is an answer, not an error.
  - Effect: `GET /v1/tfps/status`, `/banned`, `/dropped`, `/labels` and `POST /v1/tfps/ban`, `/unban` answer the same shapes.
  - Do: `--tfps-ctl PATH` and `[tfps] ctl` / `[tfps] db` locate `tfps_ctl`; otherwise sipnab looks on `PATH` when a TFPS tool runs.
  - Limit: TFPS stays optional; without it every surface answers `installed: false` with a reason, and startup logs nothing about it.

### Changed

- **The homepage shows one card per standard, each held to what the code does.**
  - Was: six "Quality Metrics" cards repeated G.107, RFC 3550 and RFC 3611, promised a 1-5 MOS scale, and described an uncalled routine.
  - Effect: five cards (G.107, G.113, G.114, RFC 3550, RFC 3611) each link the standard and list the metrics it grounds.
  - Effect: a "Standards Implemented" band covers SIP, SDP, RTP payload types, DTMF events, SRTP, TLS, STUN, HEP and vCon.
- **The scanner detector knows the `pplsip` User-Agent.**
  - Effect: one signature, measured on live traffic on 2026-09-03, beside `friendly-scanner` and `sipvicious`.

## [0.5.147] - 2026-09-03

### Added

- **`--fraud-destination <ISO,...>` reports an INVITE to a watched country on sight.**
  - Effect: every fraud finding carries the resolved destination; `+1 809` resolves to `DO`, not `US`.
  - Limit: a number with no international prefix is domestic and never matches.
  - Effect: the dial-plan stripping and country lookup come from the TFPS project (Apache-2.0), so a machine without TFPS behaves as before.

### Fixed

- **`--hep-parse` no longer lets a forged inner source pass the origin gate.**
  - Was: SIP unwrapped from HEP in a pcap or on an interface counted as `Wire`, eligible for a jail line and a kill response.
  - Effect: it carries `InputOrigin::Hep`, so a kill or jail line needs `--hep-allow-kill`, as for `--hep-listen`.

## [0.5.146] - 2026-09-03

### Changed

- **Detector source maps evict in constant time under a spoofed-source flood.**
  - Was: a full 10,000-entry map scanned every entry per packet on the capture thread, under both store write locks, while readers waited.
  - Effect: the registration flood, scanner and fraud detectors and the alert engine's maps evict their least recently used entry.
  - Effect: admitting a source to a full flood-detector map cost 371 times the empty-map cost; it now costs 1.3 times.
  - Was: under a rule like `scanner:5/1m`, sources that each fired once grew the alert event map without bound.

### Fixed

- **`--fail2ban` no longer warns of an empty jail log beside `--reg-flood`.**
  - Was: `sipnab -d eth0 --reg-flood --fail2ban -N` announced `this run will emit nothing`, then wrote `reg_flood src=` lines.
  - Effect: the warning prints only when the run arms no scanner detection, `-K`/`--kill-target` match or registration flood, and names every arming flag.
- **`--hep-send` stamps each message with the transport it arrived on.**
  - Was: `-d eth0 --hep-send homer:9060` sent every message on a TCP or TLS trunk as IP protocol 17, so the collector recorded UDP.
  - Effect: 6 for TCP, TLS and WebSocket, 17 for UDP, 132 for SCTP, with the pipeline's addresses, ports and timestamp.
  - Effect: a message the first-line check recognizes as SIP reaches the collector even when the full parser rejects it.
- **`--digest-leak` no longer reports a retransmitted 401 as nonce reuse.**
  - Was: a registrar repeating its final response, as [RFC 3261 section 17.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.2) requires, drew `nonce reused across challenges (replay risk)`.
  - Effect: a nonce belongs to its transaction (Call-ID, CSeq, top Via branch); reuse on another transaction is still reported, once.
- **`--reg-flood` counts challenged failures, not REGISTERs.**
  - Was: an SBC re-registering two hundred phones after a restart, all answered `200 OK`, drew a `reg_flood` line and a `--fail2ban` ban.
  - Effect: only a REGISTER with `Authorization` or `Proxy-Authorization` that drew a `401` or `407` counts; any `2xx` clears the count.
  - Effect: the alert detail reads `auth_failures=N registers=M threshold=T`.
- **`--reg-flood` measures its window in capture time.**
  - Was: `sipnab -I yesterday.pcap --reg-flood --fail2ban -N` saw an hour of once-a-minute re-registration as sixty REGISTERs in one second.
- **A 401 flood cannot exhaust the registration flood detector's memory.**
  - Was: a `401` or `407` toward any destination created an uncapped entry; a response now updates an existing source only.
- **`--fail2ban` writes no jail line for a HEP-carried detection without `--hep-allow-kill`.**
  - Was: any host allowed by `--hep-allow` could send HEP-wrapped REGISTERs naming a customer's SBC, and the jail banned the SBC.
  - Effect: wire traffic is always written, HEP traffic only under `--hep-allow-kill`, uprobe traffic never; the finding still reaches alerts.
  - Effect: a run pairing `--fail2ban` with HEP input and no opt-in says at startup that its jail log stays empty.

## [0.5.145] - 2026-09-03

### Changed

- **Documentation, help text and the site describe sipnab on its own terms.**
  - Effect: they no longer describe flags and TUI conventions by reference to two other projects; no user-facing flag changed.
  - Limit: the hidden `-r` compatibility no-op still works as before.

## [0.5.144] - 2026-09-02

### Fixed

- **`--export-vcon-when` accepts the aliases `--filter` accepts.**
  - Was: `--filter problems` exited 0 and `--export-vcon-when problems` exited 1, though `cli-reference.md` says both speak one language.
  - Effect: both resolve through one path, with the ten diagnostic aliases and the operator's `[diagnosis]` thresholds.

## [0.5.143] - 2026-09-02

### Fixed

- **`--redact-map` reverses every token to the value it stood for.**
  - Was: an address inside a Call-ID went through redaction twice, so its map row returned another token, `65.5.235.78`, not the original.
  - Was: the vCon `subject` carried a token no map row could reverse.
  - Effect: no value in the map is itself a key.
- **`--mcp` implies `--no-tui`, as its help says.**
  - Was: the binary exited 2 demanding `--no-tui`, the flag its help promised to set.
  - Limit: the stdout-conflict refusals stay, since MCP owns stdout for the JSON-RPC wire.

## [0.5.142] - 2026-09-01

### Added

- **The MCP tool `validate_vcon` checks a container against the schema sipnab vendors.**
  - Effect: three verdicts; `valid-except-documented-deviation` names only the empty Dialog Object `{}`, agreed at IETF 124 and rejected by Appendix B's schema.
  - Limit: a `transfer` object missing `start` stays an error.
- **`export_vcon` takes a filter and returns a digest.**
  - Effect: it accepts the filter vocabulary `--export-vcon-when` takes, bounded by `--mcp-max-rows`, in one call.
  - Effect: every entry carries its container's SHA-256, from the same function `--vcon-digest` calls.
- **`decode_ng` and the message surface say when plaintext came from a uprobe.**
  - Effect: `SSL_read`/`SSL_write` bytes, which have no frame, offset or capture timestamp, carry a label; wire messages stay unmarked on human surfaces.

### Changed

- **The homepage video shows the call `/analyze` offers.**
  - Was: the hero still, its animation and the analyze page's sample were three different captures.

### Fixed

- **A build without `vcon` no longer advertises the two vCon tools.**
  - Was: a `native,hep,api,mcp,mcp-http` binary listed `export_vcon` and `validate_vcon` in `tools/list` and refused every call.
- **`server_capabilities` names every feature the crate declares.**
  - Was: it listed ten and omitted `vcon`, `bpf` and `wasm`, though refusals told operators to consult it.
- **A media subscriber no longer counts as the party the call is with.**
  - Was: sipnab ignored rtpengine's `pub/sub` mark, so a recorder or fork came back as the other end and a two-party call showed three.
  - Effect: the ports stay attributed to the call, no longer as a leg.
- **Calls on older rtpengine relays show the other side.**
  - Was: older rtpengine wrote `in dialogue with` as a byte string, which sipnab never read.
- **An exported container's omissions reach the agent that asked for it.**
  - Effect: the tool's response carries the completeness caveat, the inline-media bound applied, and one row per omission.

## [0.5.141] - 2026-09-01

### Added

- **The MCP tool `await_condition` waits for a filter to match or a deadline.**
  - Effect: one call returns when the filter selects something or the deadline passes, replacing a `tail_dialogs` polling loop.
  - Effect: a deadline yields `matched: false` with `stopped_because: deadline`, not an error; an exhausted source ends the wait early.
  - Limit: `--mcp-max-wait-seconds` bounds it, and the response reports the clamp; nothing outlives the call.
- **MCP argument completions (`completion/complete`) cover filter aliases and format enums.**
  - Effect: a caller no longer guesses and retries.
- **`shutdown_server` and `open_capture` ask for confirmation by elicitation.**
  - Effect: it works where the client supports it; a client that declared nothing does not count as having refused.
- **`--mcp-resource-url` publishes [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html) protected-resource metadata.**
  - Effect: a 401 carries a conformant `WWW-Authenticate` challenge, so a hosted client can connect without a manual token paste.
  - Limit: sipnab publishes discovery only; it does not become an authorization server.
- **`--recommend-block` prints one block per accused address.**
  - Effect: each block holds the evidence, the counter-evidence, and a rule in the dialect you name.
  - Limit: sipnab recommends and never applies; it reaches no firewall and holds no credential.

### Changed

- **The relay control client says when the relay capped a `list` answer.**
  - Was: it presented a list truncated to one datagram as complete.

### Fixed

- **Rendered documents carry the completeness notice.**
  - Was: `render_ladder` and the `markdown` and `text` forms of the two report tools lost the signal the `json` form carries.
  - Effect: one formatter serves them and `--report`'s `INCOMPLETE RUN` block.

## [0.5.140] - 2026-08-31

### Changed

- **The MCP tool `timeline` answers with an envelope, not a bare array.**
  - Effect: rows sit under `buckets`, beside `schema_version`, `returned` and the `bucket_seconds` used, with the completeness fields.
  - Do: this is a published-shape change; a client reading the top-level array must read `buckets`.
- **The homepage hero shows the capture the analyze page serves.**
  - Was: the hero, the first demo tab and "Load a sample call" showed three different captures.
  - Effect: the alt text describes what the screenshot shows.

### Fixed

- **A vCon discloses headers the parser dropped at its size cap.**
  - Was: the parser discarded a header line at or past 8,192 bytes while the container reported "No omissions recorded".
  - Effect: `capture_completeness` carries `headers_dropped_oversize`; the bytes stay unrecoverable by design.
- **A transfer Dialog Object carries the `start` its schema requires.**
  - Effect: it takes the instant the signaling object beside it already carries.
- **One capture addressed two ways mints one vCon `uuid`.**
  - Was: `-I tests/x.pcap` and `-I /abs/tests/x.pcap` gave different values, though [draft-ietf-vcon-vcon-core-03 section 4.1.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-03#section-4.1.2) lets consumers deduplicate on it.
  - Limit: sipnab normalizes only the seed; the frame pointer keeps the operator's spelling; live devices and HEP listeners keep their names as given.

## [0.5.139] - 2026-08-31

### Added

- **The MCP tool `explain_attribution` grades where a media endpoint came from.**
  - Effect: each endpoint is `asked`, `hmac-verified`, `plain-secret`, `port-gated-only` or `not-relay-asserted`.
  - Limit: with no authentication posture configured, it reports the weakest reading.
- **The MCP tool `reconcile_orphans` says why a stream has no dialog.**
  - Effect: a relay named the endpoint and no signaling arrived, SDP named it and no dialog claims it, or nothing named it.
  - Effect: `relay_was_consulted` covers every orphan, not only the returned page.
- **The MCP tool `decode_ng` decodes a captured relay control message.**
  - Effect: it reports `on_believed_mirror_port` beside the verdict, since anything on the segment can send to that port.
- **The MCP tool `query_relay` asks the configured relay for its own view.**
  - Effect: a call already in progress when sipnab started has no control exchange left to read, so the relay's view tells which ports are its own.
  - Do: it is off unless `--mcp-allow-relay-query`; it is the only MCP tool that transmits.
  - Limit: it has no address parameter: the destination comes from operator configuration only, and an offline run never transmits.

### Changed

- **The published static-binary ceiling is 14 MB, not 13.**
  - Effect: the x86_64-musl binary is 13,666,504 bytes, up from 13,551,816 at 0.5.138.

## [0.5.138] - 2026-08-31

### Changed

- **The README leads with what the tool does.**
  - Effect: one sentence, the hero screenshot, one install line, and four commands, the first needing neither root nor a wire.
  - Effect: build and prerequisites move below; the funding and CLA badges move to a "Support the project" section.
- **The browser analyze page's ladder arrowheads are 14px, not 8px.**
  - Was: they were smaller than the 11px label beside them, and on a ladder the direction is the information.

### Fixed

- **`THIRD-PARTY-NOTICES.md` covers the dependency graph after five bumps merged together.**
  - Effect: it lists 401 crates and 3 system libraries.

## [0.5.137] - 2026-08-31

### Changed

- **A bare method name in `search_messages` also matches responses answering it.**
  - Effect: `REGISTER` matches the `CSeq` of every response to it, so it returns 2668 on the branch-scenario capture, twice the request count.
  - Do: to count requests, search the request line (`REGISTER sip:`).

### Fixed

- **`get_capture_report.frames_read` describes the capture the report covers.**
  - Was: after `open_capture`, it kept the startup capture's count, `frames_read: 852` beside `dialogs_examined: 7` for a 633-packet file.
  - Effect: it reads the count the loader keeps for the capture the report covers.
- **`search_messages` scans the whole message, as the filter's `payload` field does.**
  - Was: it matched method, status, `From`, `To`, `User-Agent` and body only, so `Subscription-State` returned `total_matched: 0`.

## [0.5.136] - 2026-08-30

### Fixed

- **`evaluate_expectations` documents `asr` in percent, the unit it reports.**
  - Was: the tool description called it a ratio, so `asr >= 0.95` returned `observed: 20.0, verdict: "pass", exit_code: 0`.
- **`get_dialog` refuses `max_messages: 0`.**
  - Was: `0` returned a full default page of 100; the refusal now says what to send instead.
- **The docs say a vCon party may carry a `name`.**
  - Was: three pages promised no party `name` is ever emitted; sipnab emits one with `validation` always `"none"`.
  - Do: a redaction step must cover `name` as well as `sip_display_name`.

## [0.5.135] - 2026-08-30

### Fixed

- **Registrations and subscriptions reach the `Expired`, `Pending` and `Terminated` states.**
  - Effect: a 2xx to a REGISTER carrying `Expires: 0` reports `Expired` ([RFC 3261 section 10.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-10.2.2)), no longer `Registered`.
  - Effect: a NOTIFY reports the `Subscription-State` it carries ([RFC 6665 section 4.1.3](https://www.rfc-editor.org/rfc/rfc6665.html#section-4.1.3)); `pending` and `terminated` read as `Active` before.
  - Effect: a 2xx to a zero-interval SUBSCRIBE terminates the subscription ([RFC 6665 section 4.2.1](https://www.rfc-editor.org/rfc/rfc6665.html#section-4.2.1)).
- **A valueless `Contact` parameter no longer hides the registration expiry.**
  - Was: `;ob`, which `pjsip` and Asterisk send by default, stopped the parse before the `Expires` header fallback.

### Changed

- **The MCP tool index groups its 51 tools by category.**
  - Was: a flat list was the first thing a reader met.
- **The sample capture ends registrations and subscriptions in five different states.**
  - Effect: `Registered`, `Expired`, `Active`, `Pending` and `Terminated` each have a worked example.

## [0.5.134] - 2026-08-30

### Changed

- **`docs/mcp-tools.md` groups its 51 tools by the reader's question.**
  - Effect: eight groups: Survey, Find, Diagnose one call, Conformance and rules, Security, Evidence and provenance, Export and handoff, and Capture control.
- **The one-click sample capture shows a phone's whole life.**
  - Was: its SIP sat on port 5080, outside the default `--portrange 5060-5061`, so `sipnab -I sample-call.pcap` reported zero SIP messages.
  - Effect: on port 5060 with [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html) addresses, it holds a challenged REGISTER, an OPTIONS probe, a PCMU call and a BYE.
  - Do: `demos/gen-sample-call.py` regenerates it.

### Fixed

- **A valueless `Contact` parameter no longer hides the registration expiry.**
  - Was: a first parameter without a value, such as `;ob`, `;lr` or `;isfocus`, stopped the parse before the `Expires` header fallback.
  - Was: `Contact: <sip:a@host>;ob` with `Expires: 0` read as no expiry, though RFC 3261 10.2.1.1 allows the interval in either place.
- **`docs/rest-api.md` says a vCon can carry media.**
  - Was: it said a vCon carries none; with `--retain-audio` the export emits the dialog's decoded WAV inline as base64.
- **The MCP page says both `get_dialog` and `get_message` fence their text.**
  - Was: it said `get_dialog` returns `from`, `to`, `contact` and `sdp` verbatim.
- **`docs/mcp-deploy.md` and `SECURITY.md` say `open_capture` clears the stores.**
  - Was: they promised no tool mutates the stores.
- **sipnab no longer names the flags `--max-dialogs` and `--export-audio`, which do not exist.**
  - Was: `--analyze`, the retention notice, JSON, MCP evidence notes and a vCon's `refusal` field named them.
- **The docs cover eight more facts operators need.**
  - Effect: `--user` is a no-op unless the process is root; the HEP HMAC token version is 2, and sipnab refuses v1 by name.
  - Effect: the 1024-node filter cap is under "Parser constraints"; exec hooks inherit every environment credential; the docs name all 11 hook variables.
  - Effect: `/health` sits outside the rate limiter, `--api-rate-limit-per-peer 0` disables it, and `POST /v1/persistence` mutates capture state.

## [0.5.133] - 2026-08-29

### Changed

- **No change to the binary: tests, CI and the debug build profile changed.**
  - Effect: every source file under `src/` is byte-identical to 0.5.132.
  - Effect: debug builds from source use `debug = "line-tables-only"`, which keeps the file and line a backtrace needs.

## [0.5.132] - 2026-08-29

### Security

- **The docs-search excerpt sanitizer strips to a fixed point.**
  - Effect: it closes a CodeQL `js/incomplete-multi-character-sanitization` alert; the file never assigns `innerHTML`.

### Added

- **The homepage leads with a whole call.**
  - Was: the first demo panel was one failed INVITE with `stream_count: 0`.
  - Effect: one capture read end to end: the REGISTER, the OPTIONS keepalive, the INVITE with three RTP streams, and the BYE.
  - Effect: the site publishes it as a JSON-lines dialog list and a drawn ladder, both checked against a live run.

### Fixed

- **The published MCP examples come from a fully loaded capture.**
  - Was: `demos/mcp-stdio.sh` called the tool while sipnab still parsed, so an INVITE showed `Result: In Progress` with 8 of 13 messages.
  - Effect: the script polls `capture_status.source_exhausted` before the real call.

## [0.5.131] - 2026-08-29

### Added

- **`--run-provenance-file` records how and on what a run started.**
  - Effect: argv, working directory, effective user, start time, version, feature set and capture identity.
  - Limit: the file is `0600` and fails closed: a record sipnab cannot write stops the run.
- **`--tui-audit-file` records the TUI's state-changing actions.**
  - Effect: captures opened, filters applied, exports and their destinations; never keystrokes or search terms.
  - Limit: it fails open; a lost record leaves a gap in the sequence numbers, and the session-end record names the records it lost.
- **MCP argument completions and resource subscriptions, both declared at `initialize`.**
  - Effect: completions come from live capture state; subscription updates for one URI coalesce over one second.
- **An OpenAPI 3.1 document and a rendered API reference ship with the site.**
  - Effect: vendored under the site's strict CSP, with the renderer's telemetry, proxy and remote fonts turned off.
- **The site gains client-side documentation search and per-page social metadata.**
  - Effect: search runs in the browser, with no server.
- **`docs/real-world-captures.md` walks through twelve redacted examples from real traffic.**
  - Effect: among them a default port range that discarded 76% of a trunk, and a 90% loss figure from three bursts totalling 540 ms.

### Changed

- **Documentation links land on what their text names.**
  - Was: 51 of 243 cross-page links landed somewhere that did not answer the link text.

### Fixed

- **A long chain of `or` terms in a filter no longer aborts the process.**
  - Was: over stdio and authenticated HTTP, a chain such as `a or b or c` overflowed the stack, in evaluation and in `Drop`.
  - Limit: sipnab bounds expressions at 1024 nodes, 31 times the largest sipnab itself builds.
- **`--hep-auth-mode hmac` authenticates the addresses a packet asserts.**
  - Was: the MAC covered `version || ts || nonce || payload`, so anyone could append source and destination chunks without the key.
  - Effect: the MAC covers the whole datagram; sipnab refuses duplicate known chunks in every mode.
  - Limit: a wire-format change: a 0.5.131 collector refuses every packet from a 0.5.130 sender, and refuses a version 1 token by name.
- **Sniffed rtpengine NG control counts only on the control port.**
  - Was: sipnab accepted it from any source on any port, while `docs/rtpengine.md` called relay assertions authoritative.
  - Limit: the source is still not authenticated, and the docs say so.
- **A file run that could not finish its job exits 1.**
  - Was: a truncated pcap, a `--plugin` that would not load, or idle compaction dropping messages exited 0.
  - Effect: the run adds a `sipnab_run` NDJSON trailer and an `INCOMPLETE RUN` block in `--report`, as `docs/fault-model.md` states.
- **MCP tools no longer call an answer from a half-loaded capture complete.**
  - Was: `list_dialogs` returned 13 of 334 dialogs with `truncated: false`.
  - Effect: all 43 capture-derived tools carry `source_exhausted` and `source_stopped_early`; `truncated: false` waits until sipnab has read the whole source.

## [0.5.130] - 2026-08-28

### Added

- **Twelve MCP tools take the surface from 38 to 50.**
  - Effect: `group_dialogs` reports eight defined metrics per group: ASR as 2xx over seizures, ACD as conversation time, nearest-rank percentiles.
  - Effect: its NER follows [ITU-T E.411](https://www.itu.int/rec/T-REC-E.411) and excludes 408, which a proxy emits for a silent phone and an unreachable hop alike.
  - Effect: `timeline` buckets call volume on epoch-aligned intervals and keeps empty buckets, since a gap is the finding.
- **`get_call_tree` walks identifier correlations transitively.**
  - Effect: it reports timing-heuristic edges with `followed: false` without walking them, so an agent can re-root there.
- **`compare_captures` diffs the aggregates of two capture files.**
  - Effect: it ranks by absolute movement, reads each side into private stores, and leaves the loaded capture untouched.
- **Eight more tools: `describe_endpoint`, `validate_filter`, `decode_evidence`, `build_evidence_package` and four others.**
  - Effect: the others are `evaluate_expectations`, `generate_repro`, `generate_wireshark_filter` and `generate_fail2ban_rule`.
  - Effect: `evaluate_expectations` fails a rule with an empty population; an all-skipped suite reports `not_evaluated` with its own exit code.
  - Effect: `decode_evidence` returns per-header byte ranges, or none when a range would disagree with the parser.
- **MCP resources and prompts.**
  - Effect: three resources serve the filter DSL grammar, the response-code registry and the MOS grounding table, from the published pages' bytes.
  - Limit: they do not require `--mcp-file-root`, which gates only an operator's captures.
  - Effect: four prompts give the order to call tools in, each opening with `capture_status`.
- **`--mcp-sampling-budget` lets sipnab ask the client's model to narrate an observation.**
  - Effect: no API key and no model weights; requests dedupe by finding signature before spending from the hourly budget.
  - Limit: off by default, and `0` means none, not unbounded.
- **Nine RFC conformance lint rules.**
  - Effect: repeated singular headers, non-loose Record-Route, duplicate and mismatched Via branches, rebound dynamic payload types, one-way telephone-event, and more.
  - Effect: rejected streams cite [RFC 3264 section 8.2](https://www.rfc-editor.org/rfc/rfc3264.html#section-8.2), not [section 6](https://www.rfc-editor.org/rfc/rfc3264.html#section-6).
  - Effect: telephone-event cites [RFC 3264 section 7](https://www.rfc-editor.org/rfc/rfc3264.html#section-7), not [RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html), which carries no offer/answer rule.
  - Effect: the Opus rtpmap rate cites [RFC 7587 section 7](https://www.rfc-editor.org/rfc/rfc7587.html#section-7), not [section 4.1](https://www.rfc-editor.org/rfc/rfc7587.html#section-4.1), which has no [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) language.
- **`--lint-suppress-file` and `--lint-no-suppress` control lint suppression for the binary.**
  - Was: the MCP tools honored a `.sipnablint` beside a capture, while the binary ignored it.
- **`--redact` and its options redact a vCon export.**
  - Effect: identities become keyed tokens, equal exactly when the originals were; addresses go through a prefix-preserving map.
- **`top_talkers` ranks participants by address, software banner or dialed-number prefix.**
  - Effect: a dialog counts for every talker in it, so `ip` and `ua` shares sum above 100%, and the response says so.
  - Effect: `prefix` partitions, since a dialog has one dialed number.
- **Prometheus metrics cover the MCP surface.**
  - Effect: `sipnab_mcp_tool_calls_total{tool,outcome}`, `sipnab_mcp_tool_duration_seconds{tool}` and `sipnab_mcp_tool_response_bytes_total{tool}`.
  - Limit: sipnab caps distinct tool names, with a visible `other` bucket.
- **`--mcp-tools core|full` bounds what every session pays on `tools/list`.**
  - Effect: `core` keeps eight tools that still answer a whole call end to end.
  - Limit: `full` remains the default.

### Fixed

- **sipnab computes the frame digest only where it keeps a pointer.**
  - Effect: on the 535k carrier corpus, **+29% at two cores**, +11% at four, unchanged at eight.
- **`asr` means a percent in every tool.**
  - Was: one tool read it as a ratio, so a threshold copied between them was wrong a hundredfold, in the direction that always passes.

## [0.5.129] - 2026-08-28

### Changed

- **No change to the binary: the website and documentation changed.**
  - Effect: every source file under `src/` is byte-identical to 0.5.128; this release publishes the same program with a new version string.
- **The site gains a vCon capture-stack page, and the notes section reads clearly.**
  - Effect: seven notes, a sidebar grouped by kind with list markers, and per-kind labels.

## [0.5.128] - 2026-08-27

### Added

- **vCon exports carry fields the vocabulary defines that sipnab did not emit.**
  - Effect: `subject` names the dialog; `party.name` carries the display name, with `validation: "none"` beside it.
  - Effect: `party.stir` carries an observed RFC 8224 PASSporT, the JWS alone, on the caller only, transcribed and never verified.
  - Effect: `session_id` carries the RFC 7989 pair, which survives a B2BUA; sipnab omits a `nil` or malformed half.
- **`transfer` Dialog Objects record observed REFERs.**
  - Effect: they name `transferor`, `transferee`, `transfer_target` and `original` as indices; the `Refer-To` party joins the array.
  - Effect: an attended transfer, with `Replaces` in the `Refer-To` URI, points `consultation` at an empty Dialog Object, as agreed at IETF 124.
- **`--vcon-max-inline-media MIB` sets the inline media limit.**
  - Effect: batch export, the REST server and the MCP server all read one value; `0` refuses every inline body without turning export off.
  - Limit: the default stays 5 MiB, measured against a store that answers HTTP 204 and then drops larger payloads.
- **`--content-deny-tombstone` writes an identity-only container for a suppressed dialog.**
  - Effect: it declares `redacted: {"type": "content-withheld"}`, with no message trace, media or bodies.
  - Limit: off by default, since a tombstone reveals that the call existed.
- **`--vcon-digest` prints `<sha256>  <filename>` per container, in `sha256sum` format.**
  - Effect: output goes to stdout and the progress summary stays on stderr.
  - Limit: not a signature: it claims only what sipnab wrote, since a conserver adds fields on ingest.

### Changed

- **A Dialog Object that carries nothing and failed at nothing names no `type`.**
  - Was: it said `incomplete`, which [section 4.3.1 of the core draft](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-03#section-4.3.1) (`draft-ietf-vcon-vcon-core-03`) defines as a failed setup.
  - Effect: `incomplete` now means a final response sipnab observed to fail, with the reason the draft requires.
  - Limit: the draft's schema contradicts its [section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-03#section-4.3) prose; the vendored copy carries that one deviation (working group issue #20).
- **REST errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html) `application/problem+json`.**
  - Was: a bare status code with no body; the `type` slug derives from the status.

### Fixed

- **The vCon spool never hands a reader a partial container.**
  - Was: `--export-vcon-dir` truncated and refilled each file in place, and a failure there destroyed the previous container too.
  - Effect: both it and `--vcon-out` stage under a dot-prefixed sibling, `sync_all`, rename, and sync the directory.
- **`--hep-parse` no longer switches off relay media naming.**
  - Was: unwrapping HEP dropped the wrapper's metadata, so sipnab discarded mirrored rtpengine `ng` control and every relay stream stayed orphaned.
  - Effect: the unwrap carries the capture protocol and correlation id forward; an `ng` reply has no `call-id` without it.

## [0.5.127] - 2026-08-26

### Added

- **Conditional vCon creation, and a runtime gate that only ever narrows.**
  - Effect: `--export-vcon-when <EXPR>` writes one container per matching dialog into `--export-vcon-dir`, in the language `--filter` speaks.
  - Effect: `--content-deny-header <NAME>` suppresses content for any dialog carrying that header.
  - Do: `GET`/`POST /v1/persistence` stops content reaching disk mid-run, and `{"enabled": true}` restores it as far as the invocation allowed.
  - Limit: every input other than the command line may only narrow; there is no header that asks sipnab to record.
  - Effect: containers report `gate_closed_during_run` and `dialogs_suppressed_by_deny` as decisions, not capture faults.

## [0.5.126] - 2026-08-26

### Fixed

- **A relay port reused by a new call no longer credits the previous call.**
  - Was: when rtpengine reused a pooled port, sipnab named the ended call for media on it, for the 300 s an endpoint stays live.
  - Effect: a socket whose call did not change is still reported once, so its staleness clock keeps running.
- **A hostile `ng` datagram can no longer cost a core.**
  - Was: duplicate-key checks were quadratic, so one well-formed 65535-byte datagram with about 8200 keys took 97.8 ms to parse.
  - Effect: 4096 keys went from 90.6 ms to 6.1 ms, a linear cost.
  - Limit: by default the `--hep-allow` allowlist is empty and `--hep-rate-limit-per-peer` is `off`, with a global ceiling of 50 000/s.
- **The bencode decoder refuses a `+` sign in numbers and lengths.**
  - Was: `i+5e` decoded as `5`, and a key length such as `d+5:helloi0ee` decided how many bytes the key claimed.
  - Effect: both sites require digits, with a negative sign only where one belongs.
- **The relay reconciler stops storing sockets once it has spent its question budget.**
  - Was: on a long live capture with `--rtpengine`, it kept one never-released entry per distinct socket.
  - Effect: the set cannot outgrow `DEFAULT_BUDGET`; what an operator sees does not change.

## [0.5.125] - 2026-08-25

### Added

- **`sipnab --hep-listen` decodes rtpengine's `ng` control plane.**
  - Was: the listener stripped the HEP wrapper and its correlation id, so no `ng` message reached the parser, though three documents offered the method.
  - Limit: rtpengine takes exactly one `--homer` destination.
- **`--export-vcon <CALL-ID>` and the `export_vcon` MCP tool export a vCon.**
  - Effect: the flag writes the container to stdout, or to `--vcon-out <PATH>`; the tool answers with structured JSON.
  - Effect: an unsigned observer vCon (`draft-ietf-vcon-vcon-core`, syntax `0.4.0`), with no party `name`, carrying what the capture missed.
  - Do: it needs the `vcon` Cargo feature, in `full` but not the default set; a build without it refuses each door by name.
  - Limit: `--export-vcon` implies `-N`, and owns stdout when the container goes there.
- **A vCon can carry the audio a run retained, as an observer's `recording`.**
  - Effect: inline base64url, `audio/x-wav`, with a `content_hash` of `sha512-` plus the SHA-512 of the decoded bytes, matching `sha512sum` on the `.wav`.
  - Effect: a `recording-set` carries the call's media window when a payload ring wrapped; `parties` names a channel only when its socket matches that party's SDP.
  - Limit: above a 5 MiB encoded budget sipnab refuses the media and says so; one store silently drops payloads above 10485760 bytes.
  - Effect: `capture_completeness.media` says `carried`, `refused-over-budget`, `none-decodable` or `not-considered`; `media_note` carries the provenance note of the WAV file.
- **The vCon message trace carries the SIP headers, keyed by name with array values.**
  - Effect: a repeated `Via` or `Record-Route` keeps the path.
  - Limit: `Authorization`, `Proxy-Authorization`, `WWW-Authenticate` and `Proxy-Authenticate` never travel.
- **A vCon party carries `tel` for an [RFC 3966](https://www.rfc-editor.org/rfc/rfc3966.html) global number user part.**
  - Effect: the dialog object carries `sip_from_tag` and `sip_to_tag`, which tell the legs of a forked INVITE apart.
  - Effect: a conserver indexes parties by `tel`, `mailto` and `name` only, so a container without one answers only to its UUID.
- **`examples/export_vcon.rs` reads a capture and prints a vCon.**
  - Effect: it compiles with the tree, so it cannot drift from the API; the walkthrough's Rust fragment never compiled.
- **`GET /v1/report` returns the whole-capture analysis over REST.**
  - Effect: findings across every dialog and stream, orphaned media, STUN and ICMP evidence, and what the retention caps shed, like `--report`.
- **`GET /v1/stats` says which capture its counts came from.**
  - Effect: `capture_identity`, `source`, `capture_name`, `uptime_sec`, `source_exhausted`, `writing_to` and `unsaved`, the same fields as MCP `capture_status`.
  - Effect: `get_stats` holds the capture, dialog and stream locks across the read, so the counts belong together.
- **The docs cover several rtpengine instances behind one proxy.**
  - Effect: a call's media lands on exactly one relay, so finding it is a routed lookup, not a broadcast.
  - Do: run one sipnab per host, and ask the relay named by the proxy's SDP `c=` address; a relay that never carried the call answers 404.
  - Limit: sipnab aggregates nothing across nodes, a limit `docs/design/positioning.md` sets.

### Fixed

- **A vCon `uuid` no longer collides for dialogs opening in the same millisecond.**
  - Was: about one pair in 4096 collided, and a store overwrites the record on a collision.
  - Effect: 74 discriminating bits, still deterministic; every container's identifier changes, and no release had carried the exporter.
- **The REST vCon export answers the same as the CLI and MCP exports.**
  - Was: it used the signaling-only exporter and a constant capture id, so one dialog got a different uuid and no audio.
- **The vCon page's `--export-vcon` examples work.**
  - Was: they used `-r`, a hidden compatibility no-op that swallows everything after it into the BPF filter.
- **Four places no longer say a vCon carries no audio.**
  - Effect: published sample containers list `CC` in `extensions`, the declaration for the `role: "observer"` field.
- **`docs/install.md` documents the `vcon`, `plugins` and `bpf` features.**
  - Was: it omitted `vcon` from `full`, while `docs/library.md` pointed there for every feature question.
- **`get_capture_report` returns JSON under its `json` default.**
  - Was: every call without an argument received a text blob.

## [0.5.124] - 2026-08-24

### Added

- **`--rtpengine-control <ADDR>` asks an rtpengine relay which calls it carries.**
  - Effect: a call already in progress when sipnab started gets its media attributed, not orphaned; confirmed against rtpengine 12.5.1.
  - Effect: sipnab asks once at startup and again when a stream turns up that nothing explains; it sends only `list` and `query`.
  - Limit: no poller: sipnab asks about each relay-side socket once, a per-run ceiling caps transactions, and the answer says when a bound stopped it.
  - Limit: refused on `-I <file>`, since a live relay describes today's calls, not the capture's.
  - Effect: the ask runs on its own thread with a two-second ceiling, so a quiet relay never stalls capture.

### Changed

- **The published binary-size claim is 13 MB, taken from the measured artifact.**
  - Was: the claim said "Under 12 MB", which the x86_64 musl binary had outgrown.
  - Effect: one shared sort copy returned 75,648 bytes of `.text`; the published binary is 12,527,432 bytes (11.94 MB).

### Fixed

- **sipnab refuses `--kill-ua` without scanner detection, and names the remedy.**
  - Was: `--kill-ua sipnab-test` alone over a capture with `User-Agent: sipnab-test/1.0` produced zero alerts and said nothing.
  - Do: add `--kill-scanner`, or set `[security] kill_scanner = true`; sipnab does not arm it for you, since it can transmit SIP responses.
- **The dialog report counts the relay commands sipnab could not attribute.**
  - Was: sipnab tallied `subscribe`, `publish` and `start recording` and showed the count nowhere, though two pages said it did.
  - Effect: the count sits beside the calls a media relay named.

## [0.5.123] - 2026-08-22

### Added

- **MCP `get_capture_report` returns the capture-level report, and `rtp_stats` gains an `orphaned` filter.**
  - Effect: findings across every dialog and stream, STUN, and ICMP evidence quoting SIP or media, as `--report` and REST give.
  - Effect: the `orphaned` filter lists the streams behind `capture_status`'s `orphaned_stream_count`, applied apart from the MOS bounds.
- **The MCP server exposes resources, so a remote agent can fetch an export.**
  - Was: over HTTP, `export_capture` returned a server-local path the client could not read.
  - Effect: a host can grant resource reads without granting tool calls.
- **`fields` projects columns on `list_dialogs`, `find_problems`, `tail_dialogs` and `search_by_time`.**
  - Effect: `call_id` survives every projection; the tool refuses an unknown name and lists the fields the row carries.
- **`aggregate_dialogs` counts in the store, not in the model.**
  - Effect: the buckets plus `other_count` always equal `total_matched`; a null becomes the literal `(none)`.
- **The filter DSL gains `response_code` and `response_class`.**
  - Effect: `response_code` is numeric; `response_class` takes the number or the IANA name, so `5xx` and `server failure` are one query.
  - Effect: `failure` names all three failure classes, and matching is membership, which keeps `!=` honest.
- **`list_captures` reports each file's `first_packet`.**
  - Effect: an agent narrows rotated files without `open_capture`, which replaces every dialog and stream and voids its cursors.
- **The library page carries three worked examples.**
  - Effect: `call_summary` runs file to call; `rtp_quality` reports per-stream jitter, loss and MOS; `filter_dialogs` applies a `FilterExpr` through `select_dialogs`.

### Changed

- **The MCP deployment page keeps to getting MCP running.**
  - Effect: the four estate scenarios, such as several SIP servers feeding one capture host over HEP, are their own page.
- **The home page lists the most recent engineering notes from the section itself.**
  - Effect: the list cannot go stale.

### Fixed

- **Stale-offer aging works on the `-N -I file` path.**
  - Was: the batch path recorded SDP provenance as unknown, so an offer from a previous call on the same socket could still claim a stream.
- **TLS decryption guidance reports what the late-decrypt hold discarded.**
  - Was: `late_evicted` and `late_still_held` reached no output, so missing keys and discarded ciphertext looked the same.
- **The `PcapReader` example in `docs/library.md` compiles.**
  - Was: it used `?` in a `()`-returning `main` (E0277); every Rust block on that page now compiles with the suite.

## [0.5.122] - 2026-08-21

### Added

- **`docs/mcp-protocol.md` lists all seven write verbs among 35 tools.**
  - Was: it counted 32 tools and five write verbs, omitting `start_tls_capture` and `stop_tls_capture`, which attach uprobes to another process.
- **The docs describe the late-keylog recovery that shipped in 0.5.120.**
  - Was: no page described it.
  - Limit: it holds at most 4 MiB, 16 records per direction, for 5 s.
- **The docs describe 0.5.121's mirror-vs-wire disagreement report.**
  - Was: it existed only in a design note.

### Fixed

- **Offline reconstruction regains the 27% it lost from 0.5.118 to 0.5.121.**
  - Was: the merged-pcapng probe read the whole file into memory before rejecting an ordinary pcap on its first four bytes.
  - Effect: at four cores on the 128 MB corpus, 2.40M packets per second becomes 3.26M; resident memory falls from 143 to 97 MiB.
  - Limit: a pcapng still reads in full, since its interface blocks may sit anywhere in the section.

## [0.5.121] - 2026-08-21

### Added

- **When a live interface and a HEP mirror disagree, sipnab says so per call.**
  - Effect: messages seen by both, mirror-only, wire-only, and on both with differing SDP, each media endpoint account side by side.
  - Effect: sipnab pairs copies by transaction identity ([RFC 3261 section 17.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.3)/[RFC 3261 section 17.2.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.3)), never by arrival order.
  - Effect: it reports both accounts by name, so neither the proxy's mirror nor the wire counts as the truth.
  - Limit: a single-source run reports nothing new and allocates nothing.
  - Effect: the framing is Dan Jenkins's ([@danjenkins](https://github.com/danjenkins)): HEP reports what the proxy believes it did, the wire what left the box.
- **Every frame from a live or HEP source carries a resolvable ordinal.**
  - Effect: ordinals are per source, so each HEP sending node gets its own sequence; `first_frame` now appears beyond files.
  - Effect: under `--cores N` on a live device, the source name carries the socket index (`eth0[2]`).
  - Effect: `input_origin` reaches the dialog and the stream, and a stream records when its dialog arrived over a different source.
  - Effect: SDP endpoints expire after 300 s, per [RFC 3261 section 16.8](https://www.rfc-editor.org/rfc/rfc3261.html#section-16.8) Timer C, on the capture clock.

## [0.5.120] - 2026-08-21

### Fixed

- **A SIP message split across two TLS records arrives whole.**
  - Was: sipnab judged each decrypted record alone, so an INVITE kept its headers and lost its SDP offer in the next record.
  - Was: the first SDP stored was then the next hop's rewrite, and the run reported a NAT mismatch the capture did not hold.
  - Effect: framing happens after decryption, on the stream, as for cleartext SIP over TCP.
  - Credit: Reported by Dan Jenkins ([@danjenkins](https://github.com/danjenkins)).
- **TLS 1.3 handshake plaintext no longer reaches the SIP layer.**
  - Was: a `NewSessionTicket` shares outer content type 23 with application data, and its bytes framed the next message as garbage.
  - Effect: sipnab reads the inner type ([RFC 8446 section 5.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2)); two tickets had cost a `100 Trying` outright.
- **sipnab recovers records that arrived before their keys.**
  - Was: `SSLKEYLOGFILE` writers such as eCapture emit secrets after the handshake, so sipnab dropped the INVITE, which in the field preceded its keys by 56 ms.
  - Effect: sipnab holds ApplicationData it cannot yet decrypt, per TCP direction, bounded in bytes, and replays it when the keylog grows.
  - Limit: no hold when no further keys can arrive, as in `-I capture.pcap --keylog keys.log`; the hold retires by age.
  - Effect: it reports recovered, evicted and still-held counts; a reproduction capture went from 0 of 17 records to the whole call in 0.55 seconds.

## [0.5.119] - 2026-08-21

### Added

- **A live interface and a HEP listener can run in one process.**
  - Effect: HEP supplies the signaling and the NIC the RTP for the same calls, matched by the SDP media endpoint.
  - Do: for example `sipnab -N -d eth0 -L 0.0.0.0:9060 --hep-allow 192.0.2.0/24`.
  - Limit: with no BPF filter the composite captures no media, and sipnab warns with the fix.
  - Limit: refused: `-I` with `-L`, `--multi-device` with `-L`, and writing a capture file from a composite.
  - Credit: Raised by Dan Jenkins ([@danjenkins](https://github.com/danjenkins)) alongside #245, from real deployment experience.

### Changed

- **sipnab reads a multi-file `-I` set with one thread per file.**
  - Effect: over eight rotated files of 535,000 packets, peak throughput moves from 3.66M packets/s at four cores to 4.71M at eight.
  - Limit: two and four cores run 1.5% and 4.0% slower, and peak RSS rises, 168 to 286 MiB at two cores.
  - Effect: each worker still sees its packets in capture order, so it reports the same loss and jitter as before.
  - Limit: a single-file `-I` and a run with `--count` keep the serial reader.

## [0.5.118] - 2026-08-20

### Fixed

- **The `*-linux-gnu` release binaries carry the eBPF uprobe backend.**
  - Was: `bpf` was not in the `full` feature set every release built, so `--uprobe-tls` shipped only the `tracefs` backend, which sees no socket.
  - Effect: the four gnu targets, which the `.deb` and `.rpm` serve, carry the `bpf` backend that recovers real peer addresses.
  - Limit: not on musl: the backend adds 589,952 bytes, which would put the 12 MB musl binary 259,464 bytes over its ceiling.
- **`sipnab --version` reports `bpf` and `plugins`.**
  - Effect: an operator told at runtime that the binary lacks one can check which build they hold.
- **The third-party notices and the SBOM describe the binary shipped.**
  - Was: generated with `--features full`, they would have omitted `aya`, `aya-obj`, `object` and `assert_matches` from the `full,bpf` release.
- **sipnab reads a merged pcapng whose interfaces disagree.**
  - Was: libpcap refuses differing snapshot lengths and link types, so files from `mergecap` or mixed interfaces were unreadable.
  - Effect: sipnab decodes such a file itself, taking each frame's link type from the interface that recorded it.
  - Effect: on [The Ultimate PCAP](https://weberblog.net/the-ultimate-pcap/) by Johannes Weber ([@webernetz](https://github.com/webernetz)), 51,328 packets, 21 SIP messages and 101 RTP streams.
  - Effect: it reports the 33.7% of frames it could not decode by link type and EtherType, and counts blocks naming an interface the file never described.

## [0.5.117] - 2026-08-20

### Fixed

- **TLS 1.3 decryption continues past a KeyUpdate.**
  - Was: after a key change nothing in that direction decrypted, with no error, though [RFC 8446 section 5.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.3) resets the sequence number at each key change.
  - Effect: sipnab derives the next secret with `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)` ([RFC 8446 section 7.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.2)) and restarts that direction's counter.
  - Limit: only the sender's direction rotates; the peer's own KeyUpdate ([section 4.6.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.3)) rotates its side when it arrives.
  - Effect: a connection up for months becomes readable at its next key change, without restarting it.
- **sipnab locks key material in memory so swap never writes it to disk.**
  - Was: TLS master secrets, record keys and SRTP keys sat in memory the kernel could page out, and a swapped page outlives the process and `zeroize`.
  - Effect: sipnab calls `mlockall(MCL_CURRENT | MCL_FUTURE)` when it loads key material.
  - Limit: not fatal on failure; sipnab reports locked, or not locked and why, naming `ulimit -l` and `LimitMEMLOCK=`.

## [0.5.116] - 2026-08-20

### Fixed

- **A trunk older than the TLS lock-on ceiling becomes readable as traffic arrives.**
  - Was: the sequence search restarted from zero on every record, so a trunk up for months never decrypted.
  - Effect: each failed search raises a per-direction floor, so coverage accumulates across records while each record's cost stays capped.
  - Effect: sipnab keys the floor by address pair, not client or server role, and the search span stays fixed for the whole record.

## [0.5.115] - 2026-08-20

### Added

- **`--tls-lockon-window` sets the TLS lock-on ceiling, in records.**
  - Effect: it sets how far into an established connection a capture may start and still be readable.
  - Do: raise it for a trunk held open for days; lower it where a key log carries secrets for many unrelated connections.

### Changed

- **The homepage says which eBPF backend a released binary carries.**
  - Was: it promised real peer addresses from the eBPF backend, which needs the `bpf` feature that no release built.
  - Effect: the docs say `full` excludes `wasm` and `bpf`, and why a stock build refuses `--uprobe-backend bpf` rather than downgrading.
- **The "no key material" diagnostic lists the TLS libraries this host maps.**
  - Effect: it names every mapped library without picking one, ends in a command you can paste, and points at `--uprobe-tls`.
- **sipnab reports a traffic secret logged twice with different values.**
  - Effect: a reloaded key log can hold two `CLIENT_TRAFFIC_SECRET_0` generations; sipnab says so rather than choosing in silence.
  - Do: restart the connection while capturing to produce an unambiguous log.

### Fixed

- **A TLS 1.3 trunk held open for hours decrypts without restarting it.**
  - Was: the record-number search stopped at 4096 records, about seven minutes at ten records a second.
  - Effect: the ceiling is 1,048,576 records, about a day at that rate, and the search widens only as records fail to open.
  - Effect: a connection captured from its handshake still costs one trial; the run-wide trial budget is four full windows.

## [0.5.114] - 2026-08-20

### Fixed

- **A live SIP-over-TLS 1.3 trunk decrypts; five separate faults stopped it.**
  - Was: `--keylog-watch` read new keys only every five seconds; it now polls on its own clock of about 100ms.
  - Was: sipnab dropped a TLS record split across TCP segments; it now reassembles each stream direction, admitting a continuation that lacks a record header.
  - Was: any second TLS handshake wiped every derived session; sessions other than TLS 1.2 now survive it.
  - Was: with several secrets logged for one `client_random`, as eCapture writes, sipnab took the first; it now takes the latest.
  - Effect: all five fixes came with regression tests (#245).
  - Credit: Diagnosed and patched by Dan Jenkins ([@danjenkins](https://github.com/danjenkins)).
- **TLS 1.3 decryption recovers from a missed record.**
  - Was: sipnab tried only sequence zero ([RFC 8446 section 5.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.3)), so one lost record, or a capture joined mid-connection, ended decryption.
  - Effect: both directions search forward, wide to lock on and narrow once decrypting; the AEAD tag rejects a wrong sequence number.
- **A capture full of unreadable TLS no longer reads as one with no SIP.**
  - Was: `--keylog` with `No SIP traffic found` fit an empty capture and an unopenable one alike.
  - Effect: the run reports records seen against records opened, and names the case and remedy: no key material, no matching session, or nothing decrypting.
- **The `.rpm` installs on Fedora and RHEL.**
  - Was: `dnf` refused it with `nothing provides libpcap.so.0.8()(64bit)`, Debian's SONAME, on hosts that had libpcap.
  - Effect: the packaged binary names `libpcap.so.1`, and the builder deletes an artifact `dnf` cannot install.
  - Credit: Reported by Ihor Olkhovskyi ([@igorolhovskiy](https://github.com/igorolhovskiy)), who hit it installing on Fedora 44 (#244).
- **The full `.rpm` no longer requires ALSA.**
  - Was: the lazily loaded audio plugin made `libasound.so.2` a hard `Requires`, which blocked installs where repositories carry no alsa-lib.
  - Effect: `Recommends: alsa-lib` stays, as the spec intends.

## [0.5.113] - 2026-08-19

### Changed

- **No change to the binary: only contributor tooling changed.**
  - Effect: every source file under `src/` is byte-identical to 0.5.112.

## [0.5.112] - 2026-08-19

### Changed

- **The MCP documentation is four pages instead of one.**
  - Was: `docs/mcp.md` was 3435 lines, and a reader met transport and token setup before any tool returned a result.
  - Effect: `mcp.md` introduces it with one working example; `mcp-deploy.md` covers deployment scenarios; `mcp-tools.md` covers every tool.
  - Effect: `mcp-protocol.md` holds the security model, the write verbs and the stdio invariant.
  - Limit: existing links keep working; `docs/mcp-walkthrough.md` is now `docs/mcp-deploy.md`.

## [0.5.111] - 2026-08-18

Not released. There is no `v0.5.111` tag and no GitHub release for this version, and these changes first shipped in 0.5.112.

### Added

- **STUN evidence settles the private-SDP-address question without a media stream.**
  - Effect: a mapped or relayed public address raises `private_media_address` on its own, carried as `diagnosis.stun_sdp_mismatch`.
  - Limit: silence counts only from a public STUN server; the correlation is by client IP, and the evidence says it comes from outside the call.
- **`--analyze` / `--json-analyze` list every problem in a capture, worst first, with frames.**
  - Effect: it aggregates the per-dialog diagnosis and the capture-level evidence, deriving nothing new.
  - Limit: it refuses a clean verdict over a capture that did not fully decode.
- **`--stun` / `--json-stun` show STUN and TURN transactions and what each learned.**
  - Effect: method, client, server, attempts, response, RTT, mapped and relayed addresses, and the TURN allocation and channel tables.
- **A lapsed TURN allocation is a finding.**
  - Effect: traffic past the last granted lifetime with no Refresh means the relay tore down, and media stopped with no SIP message to explain it.
  - Effect: stderr, `LAPSED` in `--stun`, `lapsed: true` in `--json-stun`, `turn_allocation_lapsed` in `--analyze`, and `sipnab_nat_lapsed_turn_allocations`.
- **sipnab reads five more TURN attributes that change a diagnosis.**
  - Effect: `DATA`, `REQUESTED-ADDRESS-FAMILY`, `EVEN-PORT`, `DONT-FRAGMENT` and `RESERVATION-TOKEN`.
  - Limit: sipnab refuses a truncated `LIFETIME` rather than zero-extending it.
- **The LLMNR host roster names who is looking and who answers.**
  - Effect: queries name hosts that are looking, responses name hosts that own a name, and the roster reports a name nothing answers for as unresolved.
  - Limit: a host that runs LLMNR at all carries the exposure the Responder tool abuses.

### Changed

- **`docs/troubleshooting.md` separates the cases of a rewritten SDP address.**
  - Effect: it gives the three cases STUN evidence separates and what each proves, including the one that proves nothing.

### Fixed

- **Windows name lookups no longer become phantom RTP streams.**
  - Was: an LLMNR query on port 5355 passed the RTP pre-filter, and showed as a one-packet stream with SSRC `0x00000000`.
  - Effect: sipnab claims LLMNR during classification, before any media check; nothing here feeds call diagnosis.
- **TURN ChannelData framing must account for the whole datagram.**
  - Was: sipnab unwrapped any frame whose declared length merely fit, so a stray datagram with the right two leading bytes got reclassified.

## [0.5.110] - 2026-08-18

### Added

- **STUN and TURN parsing reads every attribute that changes a diagnosis.**
  - Effect: `MAPPED-ADDRESS`, the pre-[RFC 5389](https://www.rfc-editor.org/rfc/rfc5389.html) form, so older servers' successful responses no longer read as no answer; the XOR form wins.
  - Effect: sipnab reports a `401` with `REALM` / `NONCE` as an authentication challenge, not a blocked path, and records only that a nonce is present.
  - Effect: `ALTERNATE-SERVER` names where a `300` redirect points.
  - Effect: TURN `CHANNEL-NUMBER` and `REQUESTED-TRANSPORT` describe a relay path.
  - Limit: `MESSAGE-INTEGRITY` and `MESSAGE-INTEGRITY-SHA256` stay unread, since checking them needs credentials a passive observer lacks.
- **sipnab verifies STUN `FINGERPRINT`.**
  - Effect: verified, present-and-wrong, and absent are three distinct states; it also separates real STUN from a payload carrying the cookie bytes.
- **sipnab reads the ICE attributes `USE-CANDIDATE`, `PRIORITY` and the controlling/controlled roles.**
  - Effect: the nomination shows whether ICE converged, and sipnab reports both sides claiming controlling as a role conflict.
  - Limit: reported, never decided: sipnab is not an ICE agent.

### Changed

- **Prometheus has its own page.**
  - Effect: [Prometheus Metrics](https://sipnab.com/docs/metrics/) sits beside Integrations in the nav, next to HEP and not merged with it.
  - Was: its content started 86% of the way down the 1,195-line REST page.

### Fixed

- **The docs cover STUN and TURN.**
  - Was: 0.5.109 shipped the parsing with no user-facing documentation.
  - Effect: troubleshooting separates a reply that never comes from a reply that says no; the encapsulations page has the coverage table.

## [0.5.109] - 2026-08-17

### Added

- **sipnab reads STUN and TURN, and says when a NAT question went unanswered.**
  - Was: a one-way-audio capture holding two unanswered STUN Binding Requests read as `No SIP traffic found. Check that the capture contains SIP packets`.
  - Effect: a retransmission counts as one unanswered question with N attempts; an error response counts as answered.
  - Effect: silence points at something in the path discarding UDP, most often a web filter, secure web gateway, firewall or IPS.
  - Effect: TURN `Allocate` attributes (`XOR-RELAYED-ADDRESS`, `XOR-PEER-ADDRESS`, `LIFETIME`) parse, and sipnab recognizes ChannelData by channel number.
- **`--capture-profile signaling|full` picks a `--snaplen` by purpose.**
  - Effect: `signaling` uses 1500, so a long INVITE keeps its headers; an explicit `--snaplen` overrides it.
  - Limit: truncation breaks `--retain-audio`, WAV export and Opus decode, and degrades `-O` re-emit.
- **`sipnab_capture_snapped_frames_total` and `sipnab_nat_unanswered_requests` report capture quality.**
  - Effect: both appear in Prometheus, `/v1/stats` and MCP `capture_status`; the NAT one is a gauge, since a late answer removes a transaction.

### Changed

- **The TUI stream list shows the media verdict every other surface had.**
  - Effect: the column and the media hint come from one function, so they cannot disagree.
- **`--cores N` reaches live capture.**
  - Effect: on a live Linux device it asks the kernel for N `PACKET_FANOUT` capture sockets.
  - Limit: processing stays on one thread, so it buys ring capacity against a dropping interface, not analysis cores.

### Fixed

- **sipnab flags a private media address offered to a public peer.**
  - Effect: an SDP `c=` line with an [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918.html) / [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193.html) / link-local address raises it only when the peer is public.
  - Limit: the check leaves out carrier-grade NAT space, since it is routable within the carrier that assigned it.
- **TURN-relayed media reaches reconstruction.**
  - Was: sipnab dropped the RTP inside ChannelData, so a relayed call reported no media.
- **A truncating snaplen says how much it cut.**
  - Was: a run that truncated 94% of its packets reported as clean.

## [0.5.108] - 2026-08-17

### Changed

- **Offline reads with `--cores 2` and above map the capture file instead of using libpcap.**
  - Effect: 3.27M against 2.38M packets/second at four cores, and 3.30M against 2.18M at eight, on a 535,000-packet corpus.
  - Limit: `--cores 1` and a run with no `--cores` still read through libpcap, so the default offline read is no faster.
  - Limit: pcapng, gzip, a non-regular file and any read with a BPF filter fall back to libpcap unchanged.
  - Do: set `SIPNAB_NO_MMAP=1` to force the libpcap path on a filesystem where mapping misbehaves.
  - Docs: [`--cores`](docs/cli-reference.md)

### Fixed

- **A truncated capture still reads as truncated on the mapped path.**
  - Was: a file cut off mid-record could stop quietly at the cut and report "read in full".
  - Effect: the byte counts in the message match libpcap's own message exactly.

## [0.5.107] - 2026-08-17

### Added

- **A page that picks a TLS capture method by the access you have.**
  - Effect: a table orders the methods by access: `SSLKEYLOGFILE`, root without a restart, root on a BTF kernel, eCapture, an old RSA server.
  - Effect: it says why nothing can decrypt a capture alone, what does not work, and which failures look like bugs and are not.
  - Effect: it sits above the mechanism-named pages in the navigation, and the homepage's TLS row lands on it.
  - Effect: the key-log route it leads with was the cookbook's [recipe "Decrypt SIP/TLS via SSLKEYLOGFILE"](docs/examples.md#decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile).
  - Docs: [Capture SIP over TLS](docs/tls-capture.md)
- **A published WASM plugins page.**
  - Effect: it covers when a plugin is the right answer, what the sandbox bounds and does not, and a worked example.
  - Limit: the sandbox bounds CPU, memory, output size and blast radius; it does not bound what a plugin reads.
  - Docs: [WASM plugins](docs/plugins.md)
- **A published authentication page.**
  - Effect: token format, audience binding, signing keys, expiry and rotation now live on the site with the other operator tasks.
  - Docs: [Bearer-token authentication](docs/auth.md)

### Changed

- **The build table and the next-steps list name `plugins` and `bpf`.**
  - Effect: both non-default features now appear in the table that says what is in a binary.

### Fixed

- **The benchmarks page names 0.5.104 as the measured release again.**
  - Was: the 0.5.105 version sweep changed its method block to 0.5.105, a release that did not exist at measurement time.
  - Docs: [Benchmarks](docs/benchmarks.md)

## [0.5.105] - 2026-08-17

### Changed

- **US English throughout: 2,904 replacements across 274 files.**
  - Effect: prose, doc comments and names spell each word one way, so a search for it finds every match.
- **`--uprobe-flavour` is now `--uprobe-flavor`.**
  - Effect: the old spelling stays as an alias, so a script that names it keeps working.
  - Effect: the MCP `start_tls_capture` parameter `flavours` is now `flavors`, and still accepts `flavours`.
  - Docs: [`--uprobe-flavor`](docs/cli-reference.md)
- **The homepage capability rows link where they claim to.**
  - Was: WASM plugins pointed at the integrations page, HEP at the cookbook, and three rows at the cookbook's top.
  - Effect: each row now lands on the page or recipe it names.
- **The Inspect, Diagnose and Export tiles are links.**
  - Was: they looked clickable and were not.

## [0.5.104] - 2026-08-17

### Changed

- **Offline file reads are 29% faster on one core.**
  - Effect: 1.00M to 1.29M packets/s at `--cores 1`; four-core throughput stays the same and RSS is 3 MiB lower.
  - Limit: live capture, replay and a non-regular input such as a FIFO still send one packet at a time.
  - Effect: the in-flight packet cap keeps its meaning, and the report is byte-identical.

## [0.5.103] - 2026-08-16

### Added

- **[A walkthrough for reading SIP over TLS without keys](https://sipnab.com/docs/uprobe-walkthrough/).**
  - Effect: it covers what the feature is and is not, its security implications, its limits with a test for each, and both backends.
  - Limit: no Linux, no tracefs, no root or no BTF stop it outright; a probe on the wrong symbol captures nothing and looks healthy.
  - Docs: [Reading SIP over TLS without keys](docs/uprobe-walkthrough.md)
- **Every capability on the homepage links to the page that documents it.**
  - Effect: eBPF TLS capture and the WASM plugin host are findable from the homepage.

### Changed

- **`aya` 0.13 to 0.14 for the eBPF backend.**
  - Effect: verified against a live SIP-over-TLS trunk, it recovers the same peer addresses as before.
  - Effect: the reader borrows samples from the kernel ring, so a cloned scratch buffer can no longer read no events silently.
- **The homepage says TLS plaintext capture decrypts nothing.**
  - Effect: the row states that sipnab reads plaintext inside a process, on a host where the operator has root, before encryption.

### Security

- **sipnab reads a plugin file through a 16 MiB bound.**
  - Was: loading a plugin allocated the file's whole length up front, and a config file can name the path.
  - Effect: the bound also holds against a file that grows between a check and the read.

## [0.5.102] - 2026-08-15

### Added

- **eBPF TLS capture that recovers the peer (`--uprobe-backend bpf`).**
  - Effect: sipnab pairs each TLS write with its `tcp_sendmsg` and reports the addresses the plaintext went out on.
  - Effect: no key, no certificate and no daemon restart; a write it cannot pair carries no addresses rather than a guess.
  - Limit: off by default and outside `full`; building needs nightly and `bpf-linker`, running needs `CONFIG_DEBUG_INFO_BTF`.
  - Limit: sipnab refuses the backend, rather than downgrading quietly, when either is missing.
  - Docs: [Plaintext and the peer address](docs/tls-capture.md#plaintext-and-the-peer-address)
- **Uprobe TLS capture reaches the command line.**
  - Effect: `--uprobe-tls` probes every TLS library the host runs; `--uprobe-list` reports what it would probe and exits non-zero when nothing is visible.
  - Effect: `--uprobe-library`, `--uprobe-symbol` and `--uprobe-flavor` narrow it; `--uprobe-backend` picks `tracefs` or `bpf`.
  - Effect: sipnab identifies libraries by inode, so container copies of `libssl.so.3` at one path are each probed.
  - Docs: [Reading SIP over TLS without keys](docs/uprobe-walkthrough.md)
- **MCP `start_tls_capture`, `stop_tls_capture` and `list_tls_libraries` tools.**
  - Effect: `list_tls_libraries` reports what a capture would see and needs no opt-in.
  - Do: pass `--mcp-allow-tls-capture` to enable the two tools that create kernel state; `--mcp-allow-open-capture` does not.
  - Docs: [MCP TLS tools](docs/mcp-tools-tls.md)

### Fixed

- **Uprobe reads produce SIP messages.**
  - Was: the TCP reassembler held each uprobe read for neighbors that never arrived, so both backends produced zero SIP messages.
- **The MCP walkthrough's security section names the tool that creates kernel state.**
  - Was: it claimed no tool alters the analysis; `start_tls_capture` does, and no MCP tool sends SIP.

## [0.5.101] - 2026-08-15

### Added

- **`--hep-allow` accepts a bare address.**
  - Was: `--hep-allow 192.0.2.40` exited with `missing /prefix` and the listener never bound.
  - Effect: a bare address means that host alone, `/32` for IPv4 and `/128` for IPv6, so a missing prefix only admits less.
  - Docs: [Collect and forward HEP](docs/hep.md)

### Changed

- **Media hints name the ports and SSRC, not just the addresses.**
  - Effect: one-way audio reads `RTP flowed 10.0.2.15:27942 -> 10.0.2.20:6000 only (SSRC 0x343da99b)`.
  - Effect: sipnab states when a side sends from another port than it advertised to receive, breaking symmetric RTP ([RFC 4961](https://www.rfc-editor.org/rfc/rfc4961.html)).
  - Effect: `nat_mismatch` and `no_media` hints carry the 5-tuple seen and the endpoint the SDP advertised.
  - Limit: the detection rules do not change; ports come from the SDP and sipnab never infers them.
  - Docs: [Measure call quality](docs/call-quality.md)

### Security

- **The runtime container takes Debian security updates.**
  - Effect: `util-linux` 2.41.5-0+deb13u1 fixes CVE-2026-53613 and CVE-2026-53614, which 2.41-5 in the pinned base carries.
- **Uprobe-sourced input can never trigger an active response.**
  - Effect: scanner-kill acts on wire traffic always, HEP only with `--hep-allow-kill`, and uprobe input never, with no opt-in.

### Fixed

- **The MCP page counts and describes the tool annotations correctly.**
  - Was: `docs/mcp.md` said "All 31" tools and "No tool sets `openWorldHint`"; all 32 set it to `false`.

## [0.5.100] - 2026-08-14

### Added

- **`--split-keep N` keeps only the newest N `--split` files.**
  - Effect: sipnab DELETES older files as rotation creates new ones, so `-O` becomes a ring buffer.
  - Limit: off unless passed and off at `0`; it deletes only files this run created, after closing them, and logs each.
  - Limit: a run killed mid-capture leaves what it had not deleted; the next run does not adopt those files.
  - Docs: [`--split-keep`](docs/cli-reference.md)
- **Five hard-coded REST, HEP and MCP limits became settings.**
  - Effect: `--api-max-rows` / `[limits] api_max_rows` (was 1000); `--api-rate-limit-per-peer` / `api_rate_limit_per_peer` (100/s, `0` disables).
  - Effect: `[limits] max_tracked_peers` (4096, config only, floor 2); `--mcp-max-findings` / `mcp_max_findings` (1000), past which `save_findings` refuses.
  - Effect: `--hep-hmac-window` / `[security] hep_hmac_window_secs` (30 s, bounded 1-300); the refusal warning names the window and the flag.
  - Docs: [Config reference](docs/config-reference.md)
- **Four hard-coded capture and metrics limits became settings.**
  - Effect: `--reassembly-ttl` / `[limits] reassembly_ttl_secs` (was 30 s); `--metrics-max-conn` / `metrics_max_conn` (16, floor 1).
  - Effect: `--dns-cache-entries` / `[names] dns_cache_entries` (4096); `--active-idle-window` / `[sip] active_idle_window_secs` (an hour).
  - Effect: the idle-window default is twice the [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html) default `Session-Expires`.
  - Docs: [Config reference](docs/config-reference.md)
- **`[media.codec_ie]` declares ITU-T G.107 `Ie` values for codecs sipnab has no figure for.**
  - Effect: G.722, G.726, iLBC, AMR or EVS no longer score like an unidentified codec once declared.
  - Effect: a declared codec reports `mos_grounding: "operator_declared"` in `rtp_stats`; an undeclared one still says its MOS is a placeholder.
  - Limit: sipnab refuses values outside `0.0..95.0` rather than clamping them.
  - Docs: [Config reference](docs/config-reference.md)
- **The `media_diagnostics` MCP tool reports the facts under a MOS.**
  - Effect: QoS marking, whether jitter comes from RTCP, where one-way delay came from, silence, and what the far end reported.
  - Docs: [MCP tool reference: core bundle](docs/mcp-tools-core.md)
- **The homepage leads with four MCP examples, and `demos/mcp-stdio.sh` reproduces them.**
  - Effect: the examples carry labels by what an agent asks, and the script runs one tool call over stdio with no port or token.

### Changed

- **BREAKING: `--autostop filesize:N` and `--split filesize:N` count MEBIBYTES, not decimal megabytes.**
  - Effect: `--autostop filesize:100` now stops at 104 857 600 bytes, not 100 000 000, so runs write 4.9 % more.
  - Do: divide by 1.048576 to keep the old byte figure.
- **The `--group-by` key cap is now the store's, 100000 rather than 10000.**
  - Was: a `--group-by call-id` run over 20,000 calls reported an incomplete grouping.
  - Limit: `max_grouped_messages` remains the cap that bounds the memory.
- **BREAKING: sipnab refuses `--rtp-interval` and names it.**
  - Effect: it never reached anything; stream statistics still arrive once, at end of capture.
- **BREAKING (library): several public signatures changed.**
  - Effect: `CryptoBackend::hkdf_expand` takes the hash (`CipherSuite::hash()`); `HepEndpoint` carries the transport.
  - Effect: `Cli` is 18 `#[command(flatten)]` sub-structs, so `cli.field` becomes `cli.<group>.field`; every flag stays the same.
  - Effect: `sip::stir_shaken::parse_identity_header` takes the clock; `SipMessage::stir_shaken()` passes the capture timestamp.
  - Docs: [Using sipnab as a library](docs/library.md)

### Fixed

- **TLS keylog decryption works for SHA-384 suites such as `TLS_AES_256_GCM_SHA384`.**
  - Was: key derivation always used SHA-256, so `--keylog` silently decrypted nothing against OpenSSL's first TLS 1.3 preference.
  - Effect: `tls12_prf` takes the hash from the suite too.
- **TLS 1.2 sessions build for ECDHE, ECDSA and DHE GCM suites.**
  - Was: the table listed only static-RSA suites, so `ECDHE-RSA-AES256-GCM-SHA384` (0xC030) built no session from a `CLIENT_RANDOM` entry.
  - Limit: ChaCha20-Poly1305 stays unmapped, since the backend implements no such AEAD.
- **HEP export labels TCP and TLS messages with their own transport.**
  - Was: every exported message said UDP, so a collector filtering on transport got a wrong answer.
- **sipnab sets `PR_SET_NO_NEW_PRIVS` on every run, root or not.**
  - Was: a `--setup-caps` install, the recommended one, ran every capture without it.
  - Effect: an `--on-dialog-exec`, `--on-quality-exec` or `--alert-exec` hook that relies on `sudo` finds it unprivileged.
- **Two hardening calls report their failures.**
  - Was: a failed `prctl` warned and returned success; "Core dumps disabled (decryption active)" printed unconditionally.
  - Effect: a failed no-new-privs warns and continues; failing to disable core dumps with keys resident is fatal.
  - Do: pass `--allow-coredump` to accept core dumps with keys resident.
- **A capture that begins mid-dialog reports how the call ended.**
  - Was: a call first seen at `BYE` or `CANCEL` sat at `Trying`, reported in progress hours after it ended.
  - Effect: `active_dialog_count` falls on such captures; over 61 reference captures, 100 dialogs move into `Canceled`.
  - Docs: [What shipped, and where this page was wrong](docs/design/mid-dialog-state-machine.md#0-what-shipped-and-where-this-page-was-wrong)
- **A call whose `BYE` the capture lost no longer counts as a channel in use.**
  - Effect: the `200` to a `BYE` proves the call ended ([RFC 3261 section 15.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-15.1.2)).
- **`--stir-shaken` no longer marks every token in a stored capture `Expired`.**
  - Was: sipnab measured the `iat` window against the wall clock, so any file read 60 seconds later failed.
  - Effect: the window uses the timestamp of the packet carrying the header; a live capture behaves as before.

### Removed

- **BREAKING (library): `rtp::dtmf::extract_dtmf` and `capture::declared_media`.**
  - Effect: `extract_dtmf_with_clock` takes the negotiated rate; no reported duration changes.
  - Effect: nothing called the media-declaration registry, so the documentation described a defense sipnab did not have.

## [0.5.99] - 2026-08-13

### Added

- **`[limits] max_tcp_buffer` and `[diagnosis] cn_suppression_ratio` became settings.**
  - Was: a SIP/TCP or TLS message over 64 KiB flushed mid-message and parsed as malformed.
  - Was: comfort noise above 30 percent of packets suppressed the one-way-audio finding, routine on VoLTE trunks.
  - Docs: [Config reference](docs/config-reference.md)
- **SIP-over-WebSocket ports are settable, and sipnab says what it skipped.**
  - Was: sipnab unwrapped WebSocket only on 80, 443, 8080 and 8443, and said nothing about the rest.
  - Do: set `[capture] ws_ports` or `--ws-portrange`.
  - Effect: sipnab tallies the SIP-over-WebSocket it declines to unwrap and names the ports.

### Changed

- **Burst and gap analysis uses the measured packetization time.**
  - Was: a hardcoded 20 ms understated bursts by a third to a half on 30 ms or 40 ms streams.
  - Effect: sipnab uses the inferred ptime, else the SDP `a=ptime`, else 20 ms.
- **BREAKING: MCP `search_messages` returns a page object.**
  - Effect: rows move into `hits`, beside `returned`, `total_matched`, `truncated`, `next_cursor` and `capture_identity`.
  - Do: read `parsed.hits[0]` where a client read `parsed[0]`.
- **BREAKING: MCP `security_findings` returns a page object and refuses an unknown `kinds` value.**
  - Effect: an unknown kind is an `invalid_params` error naming `scanner`, `fraud`, `digest`, `reg_flood`.
  - Effect: `armed_kinds`, `detection_armed` and `note` say which detectors ran, so an empty list means nothing tripped.
- **BREAKING: `orphaned` means "no dialog claims this stream".**
  - Was: a sweep set it 30 seconds after an unclaimed stream's first packet, so short captures reported no orphans.
  - Effect: `rtp_stats`, `orphaned_stream_count`, `/v1/streams?orphaned=`, `sipnab_rtp_streams_total{status}`, the TUI and `--report` agree.
- **MCP `search_by_time` carries `next_cursor` and `capture_identity`.**
  - Effect: a client pages a `truncated: true` window rather than re-cut into shorter ones.
- **BREAKING: every MOS sipnab reports uses the measured path delay, not an assumed 100 ms.**
  - Effect: covers `rtp.mos`, the call list, `StreamSummary.mos`, `?mos_below=`, `sipnab_rtp_mos`, `--on-quality` and the browser analyzer.
  - Effect: the source order is operator declaration, RTCP XR, the sender-report echo, then the assumption; each says which.
  - Effect: of 4041 streams, 556 scores moved; one read 4.36 where the truth is 1.00, on a 740 ms path.
  - Docs: [MOS and codecs](docs/mos-and-codecs.md)
- **BREAKING (library): `StreamSummary::from(&RtpStream)` is now `StreamSummary::of(&RtpStream, MosDelay)`.**
  - Effect: `FilterExpr::matches_dialog`, `sip::dsl::stream_mos`, `DashboardSnapshot::from_streams` and `stream_list::displayed_streams` take the delay evidence.
  - Effect: `sipnab::estimate_mos` keeps its signature and stays exported.

### Fixed

- **The stream-detail pane's MOS and its trend sparkline agree.**
  - Was: a long-haul call showed `MOS: 1.00` against a flat, healthy trend.

## [0.5.98] - 2026-08-13

### Added

- **Seven `[security] scanner_*` keys, with flags to match.**
  - Effect: the scanner thresholds fit an SBC that collapses sources and a slow sweep outside the five-second window.
  - Limit: every key refuses `0` by name; `scanner_answer_grace_ms` defaults to [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) Timer T1.
  - Docs: [Config reference](docs/config-reference.md)

### Changed

- **Every documented link points at `sipnab.com` rather than `www.sipnab.com`.**
  - Effect: the install one-liner `curl -fsSL https://sipnab.com/install.sh | sh` skips a redirect.

### Fixed

- **`export_capture`, `export_audio` and `save_to` no longer destroy a file in `--mcp-file-root`.**
  - Was: a capture staged for `open_capture` fell to a name collision, and the tool reported success.
  - Effect: all three refuse a name in use and name the blocking file; a symlink, dangling or not, counts as taken.

## [0.5.97] - 2026-08-13

### Added

- **Eight `[quality]` keys and flags set the color bands.**
  - Effect: `jitter_warn_ms`, `jitter_bad_ms`, `loss_warn_pct`, `loss_bad_pct`, `mos_warn`, `mos_bad`, `rtt_warn_ms`, `rtt_bad_ms`.
  - Limit: sipnab validates the merged set; a boundary that is not a finite, non-negative number fails.
  - Docs: [Config reference](docs/config-reference.md)
- **Six caps that truncated an answer or refused a file became settings.**
  - Effect: `max_lost_sequences`, `max_groups`, `max_grouped_messages`, `max_metadata_file_bytes`, `max_gunzip_bytes` and `mcp_max_body_bytes`.
  - Limit: the last three guard memory; their defaults stay, and the reference states what raising each exposes.
- **The MCP tool reference documents every parameter of every tool.**
  - Effect: meaning, legal values, the default and the reply; every JSON sample came from a live server.
  - Docs: [MCP server](docs/mcp.md)

### Changed

- **BREAKING: detection flags exit 2 in the default mode instead of warning.**
  - Was: `--kill-scanner` and its neighbors armed nothing there, silently.
  - Effect: a run that relied on the warning now stops, naming the flag.
- **BREAKING: `--problems`, `--slow-setup` and `--short-calls` read your configuration.**
  - Was: fixed strings `pdd > 32.0`, `rtp.loss > 2.0` and `duration < 5.0`.
  - Effect: the filters follow `[diagnosis]`, the quality bands and the fraud settings, so an unchanged command can select other dialogs.

### Fixed

- **MOS uses the round trip from a receiver report's sender-report echo.**
  - Was: 97 percent of streams that carried the evidence scored on the assumed delay.
  - Effect: over 6635 streams, 2212 moved; 20 lost more than a full MOS point ([ITU-T G.114](https://www.itu.int/rec/T-REC-G.114)).
  - Limit: in this release the delay-aware score reaches the TUI only; other surfaces still assume 100 ms.

## [0.5.96] - 2026-08-12

### Added

- **Round-trip time on every surface.**
  - Effect: MCP, the REST API, the TUI and the web UI carry it, with `round_trip_source`.
  - Effect: `xr_voip_metrics` is the endpoint's own figure, the one [ITU-T G.114](https://www.itu.int/rec/T-REC-G.114) is about; `sender_report_echo` derives it per [RFC 3550 section 6.4.1](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.4.1).
  - Limit: absent is not zero: with no report the key is absent, the TUI shows `n/a`, and MCP says unknown.
  - Docs: [MOS and codecs](docs/mos-and-codecs.md)
- **Seventeen fixed thresholds became flags and config keys.**
  - Effect: the REGISTER-flood rate, the kill budget, five fraud constants, the off-hours window, diagnosis timers, asymmetry thresholds, lint cap, findings history.
  - Effect: signaling and media thresholds live in a new `[diagnosis]` section.
  - Docs: [Config reference](docs/config-reference.md)

### Fixed

- **`--kill-rate-limit` refuses `0` from the flag as well as the config key.**
  - Was: the help text said sipnab refuses `0`, which held only for the config key.
- **The multi-node MCP walkthrough shows output from this release.**
  - Was: its transcripts came from 0.5.87.

## [0.5.95] - 2026-08-12

### Added

- **`[limits] idle_compact_after_secs` and `keep_messages_per_idle_dialog`.**
  - Effect: raise them when the ladder of a call on hold matters more than the footprint.
  - Effect: compaction warns once per run when it first drops messages, and names both keys.
  - Docs: [Config reference](docs/config-reference.md)

### Changed

- **Nine cross-page contradictions resolved against the source.**
  - Effect: recipes binding `--api` and `--hep-listen` to `0.0.0.0` without credentials, `--problems`, `--rotate`'s default and more.
  - Effect: `check_codec_negotiation` returns five results; `sdp_present_but_no_codecs` has documentation.
  - Effect: the `contrib/observability` systemd unit and README carry the credential flags that make them start.

### Fixed

- **`active_call_count` follows concurrency, not uptime.**
  - Was: a call whose `BYE` the capture missed counted forever; a soak run read 38,509 active calls against 100 streams.
  - Effect: dialogs leave the count after 3600s idle, measured from the newest message in the store.
- **sipnab says when a SIP/TCP or SCTP message hits its size cap.**
  - Limit: the SIP/TCP cap is 64 KiB.
  - Was: TCP messages split and parsed as malformed; SCTP ones vanished whole, silently.
  - Effect: both ceilings are sipnab's own, not from TCP or [RFC 4960](https://www.rfc-editor.org/rfc/rfc4960.html), and stderr says so.
- **One set of quality bands answers for every view.**
  - Was: a stream could be `Good` in the call list and `Warning` in its own detail view.

## [0.5.94] - 2026-08-12

### Added

- **The browser analyzer opens a capture inside a zip or tar.**
  - Was: dropping a `.zip` produced "does not look like a capture file".
  - Effect: the page unwraps zip (stored and deflated) and tar in the browser; nothing leaves it and the bundle stays the same size.

### Changed

- **The site and README state counts that match the source.**
  - Effect: 31 MCP tools (not 24 or 25), 30 filter DSL fields, HEP sending v3 only, and 23 release assets.
  - Effect: the static musl build omits `plugins` as well as `audio`, so `--plugin` does not exist in it.
  - Effect: the throughput tile shows the measured `2.32`, not `2.3`, with or without reduced motion.
- **The MCP server's instructions state the capture-swap rule that holds.**
  - Was: they said "No tool alters the analysis", untrue since `open_capture` can swap captures.
  - Effect: sipnab allows and gates a swap, and every response names the capture it answered from.

### Fixed

- **The browser size guard measures the uncompressed size.**
  - Was: a 200 MB gzip that expands to 2 GB passed the guard meant to stop the tab freezing.
  - Effect: the guard reads gzip's ISIZE trailer and the zip central directory.
- **A failed browser analysis asks for a bug report only for capture-like input.**
  - Effect: otherwise it says what to check, rather than "please open a GitHub issue".
- **A refused `--metrics` bind exits 2, like `--api`.**
  - Was: sipnab refused an unauthenticated non-loopback metrics bind, then exited 0 with nothing listening.
  - Effect: a loopback bind still starts.
- **Six documented commands run when pasted.**
  - Effect: the tuning recipe drops a repeated `-N`/`--no-tui`; `--tshark-filter` examples use Wireshark syntax and quote correctly.
  - Effect: `curl` examples send `initialize` and `Mcp-Session-Id` first; `jq` examples read `ua` and select responses before `.status_code`.
- **`[display] color` and `[security] kill_response` in the config file take effect.**
  - Was: both keys did nothing, since the flag's default always filled the field.
  - Effect: both resolve flag, then key, then default; sipnab validates `[security]` at startup and names a bad key and value.
- **Numeric filter fields with no value match no comparison.**
  - Was: `rtp.mos < 3.0` matched dialogs with no RTP; on one trunk capture, 2292 of 2311 dialogs.
  - Effect: `pdd`, `setup_time`, `rtp.mos`, `rtp.jitter` and `rtp.loss` treat an unknown like SQL `NULL`, `!=` included.
  - Do: select calls with no media with `rtp.packets == 0` or `no_media`.
  - Docs: [Filter DSL reference](docs/filter-dsl.md)
- **Setup time is never negative, and a re-INVITE cannot start the clock.**
  - Was: a capture opened mid-call reported `Setup: -27.98s` by pairing a re-INVITE with an earlier answer.
  - Limit: CSeq matching cannot catch this, since each side keeps its own CSeq space ([RFC 3261 section 12.2.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-12.2.1.1)).
  - Effect: an INVITE with a To-tag is in-dialog ([RFC 3261 section 8.1.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.2)); milestones from two transactions report unknown.
  - Effect: the call report, `--json-dialogs`, REST, MCP, the DSL `setup_time`, the TUI timeline and the WASM build agree.

## [0.5.93] - 2026-08-11

### Added

- **One-way delay is an input to MOS, not a constant.**
  - Was: a fixed 100 ms meant a true 300 ms one-way path scored **4.35** where the truth is **1.00**.
  - Do: set `--one-way-delay` or `[media] one_way_delay_ms`.
  - Effect: sipnab uses the declared value, else half an RFC 3611 VoIP-metrics round trip, else 100 ms, and says which.
  - Limit: the default stays 100 ms, so no existing reading moves.
  - Docs: [MOS and codecs](docs/mos-and-codecs.md)
- **`--mcp-max-rows` and `[limits] mcp_max_rows` set the MCP row ceiling.**
  - Effect: the ceiling was a compile-time 1000; a small-context agent can ask for fewer, a batch client for more.

### Fixed

- **The browser analyzer at sipnab.com/analyze runs the current build.**
  - Was: it ran a 0.5.80 build, so eleven releases of analysis fixes never reached the page.
- **A dialog with one endpoint draws a ladder.**
  - Was: a leg that loops back to one host, such as `192.0.2.1:5060 -> 192.0.2.1:5060` drew an empty pane.
- **`--filter "rtp.mos < 3.0"` scores streams the way the display does.**
  - Was: the filter's own formula diverged from the E-model by up to 1.7 MOS.

### Security

- **RUSTSEC-2026-0253: `lru` 0.18.0 to 0.18.2.**
  - Effect: fixes a potential use-after-free from missing panic safety in `LruCache::pop()`.

## [0.5.92] - 2026-08-11

### Added

- **`--hep-send` forwards RTCP as HEP type 5, beside SIP as type 1.**
  - Effect: a remote collector can report loss, jitter and MOS, not only whether calls connect.
  - Limit: RTP is not forwarded, and the `-I <file>` export notice says the audio never leaves.
  - Effect: [RFC 3550 section 6.2](https://www.rfc-editor.org/rfc/rfc3550.html#section-6.2) holds RTCP to a small fraction of session bandwidth, so a WAN link can carry it.
- **Exported HEP frames carry the capture-agent chunk (`0x000c`) as `{id}@{peer}`.**
  - Effect: a collector fed by several SBCs can tell which box a leg came from.
  - Docs: [Collect and forward HEP](docs/hep.md)

### Changed

- **BREAKING (MCP): `capture_status` replaces `stats`.**
  - Effect: one call answers capture health, with `orphaned_stream_count`, `active_dialog_count`, `active_call_count` and `capture_quality`.
  - Effect: the MCP `schema_version` moves 1 → 2.
  - Do: move a client pinned to `stats` to `capture_status`.

### Fixed

- **The MCP walkthrough's smoke test calls `capture_status`.**
  - Was: Step 0 called `stats`, so a working server answered "tool not found".
- **The installer works on RHEL-family hosts.**
  - Was: RHEL, Rocky, Alma and Fedora reported `no glibc detected` and fell through to the musl build.
- **The installer prints a working invocation when `sudo` cannot see `/usr/local/bin`.**
  - Was: the `secure_path` of RHEL made `sudo sipnab` report "command not found" after a successful install.
- **The capture-permission error gives the `setcap` command.**
  - Was: it named `CAP_NET_RAW` and stopped there.
- **The call list shows distinct hosts distinctly, and its header reads on light terminals.**
  - Was: addresses cut at 11 cells, so `192.0.2.41` and `192.0.2.412` looked alike.
  - Effect: addresses elide in the middle, keeping both ends.
- **Documentation bookmarks resolve to the right section.**
  - Was: `GET /v1/dialogs/{call_id}` and `GET /v1/dialogs` produced the same anchor.
  - Effect: path parameters read `:call_id`; sample captures download from `/raw/`.

## [0.5.91] - 2026-08-10

### Changed

- **`--cores` reconstruction is about 23% faster at four cores.**
  - Effect: 1.84–1.90M against **2.28–2.29M** packets/s, interleaved against 0.5.90; 0.5.47 reached 2.02M.
  - Effect: provenance stays the same; every stored frame pointer still verifies.
  - Docs: [Benchmarks](docs/benchmarks.md)

### Fixed

- **The content security policy's `font-src` includes `'self'`.**
  - Was: it overrode `default-src`, so it would have blocked a self-hosted font.

### Security

- **`rmcp` 3.0.1 to 3.1.1, with the upstream fix for [SEP-2260](https://github.com/modelcontextprotocol/rust-sdk).**
  - Effect: the advisory concerns an MCP client; sipnab builds only the `server` feature and was never exposed.
  - Effect: also `base64` 0.23.0 to 0.23.1; `THIRD-PARTY-NOTICES.md` lists the new `darling` crates.

## [0.5.90] - 2026-08-09

### Fixed

- **The license appears once on the homepage.**
  - Was: a pill and the footer credit both carried it; the footer credit stands.
- **The signed-provenance badge links to the instructions for verifying a download.**
  - Was: it linked to a raw attestations list.

## [0.5.89] - 2026-08-08

### Fixed

- **`--cores` throughput is 18% higher, a third of what 0.5.84 lost.**
  - Was: 0.5.84 through 0.5.88 read 1.37-1.42M pkts/s at two cores, against 2.27-2.34M for 0.5.83.
  - Effect: the workers, not the serial reader, compute the frame digest; this release measures 1.64-1.66M.
  - Effect: same input, same FNV-1a, same value, so stored frame pointers still resolve.
  - Docs: [Benchmarks](docs/benchmarks.md)

## [0.5.88] - 2026-08-08

### Added

- **Correlation on [RFC 7315](https://www.rfc-editor.org/rfc/rfc7315.html) `P-Charging-Vector`, as two strategies.**
  - Effect: `charging_vector_related_icid` (score 95) matches a `related-icid` naming the other leg's `icid-value` ([RFC 7315 section 4.6.4.1](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6.4.1)).
  - Effect: `charging_vector_icid` (score 85) matches equal `icid-value`s, which a conformant B2BUA does not carry across ([RFC 7315 section 4.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6)).
  - Effect: both report `identifier_match: true`; neither value ever reaches a response, only the strategy name.
  - Limit: the first proxy generates the icid ([RFC 7315 section 5.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-5.6)), so this helps on internal hops and **not at the access edge**.
  - Limit: there is no cardinality guard against a proxy that stamps one icid on every dialog.
- **A walkthrough for watching one call cross an SBC, a proxy and a PBX.**
  - Effect: it teaches reading `strategy` and `identifier_match`; zero correlated legs at a proxy-mode hop is a finding.
  - Effect: it covers SSH tunnels per node, NAT and a jump host through `ProxyJump`.
- **`contrib/mcp/trace-call.py` follows one call across several nodes with no interactive agent.**
  - Effect: it uses the standard library only, for a support laptop that may not permit `pip install`.
  - Limit: `Accept` must offer both media types (else 406), and later calls must echo `mcp-session-id` (else 422).

### Fixed

- **The `find_correlated` strategy table lists `via_branch`.**
  - Effect: the walkthrough lists all seven strategies and the four decision fields an answer carries.

## [0.5.87] - 2026-08-07

### Added

- **RTP streams carry the frame they began in.**
  - Effect: `--json`, `--call-report --json` streams, MCP `rtp_stats`, REST `/v1/streams` and the TUI stream export show it.
- **The MCP audit line names which token made the call.**
  - Effect: the caller field reads `bearer-verified scope=<scope> token=<id>`, the id set with `--token-id`, percent-encoded and capped.
  - Effect: the id matches what `--mcp-revoked-file` lists; stdio, unauthenticated loopback and shared secrets emit no `token=` key.

### Changed

- **This release includes everything prepared as 0.5.86, which was never released.**
  - Effect: no tag and no assets exist for 0.5.86; its entries sit in this section.
- **MCP tool calls are rate limited to 100 per second per peer by default.**
  - Effect: a client above that rate sees a `-32000` refusal it may retry, counted in the `mcp_audit` line.
  - Do: pass `--mcp-rate-limit-per-peer 0` to restore the previous behavior.
  - Limit: a peer is the transport address, so clients behind one proxy share an allowance.

### Fixed

- **`docs/mcp.md` says which MCP tools return a frame pointer, and under which key.**
  - Was: it claimed every query tool returns `frame_ref`; `lint_dialog` uses `frame_ref`, the dialog and message projections `frame`.

### Security

- **A quoted display name can no longer spoof the host and user of a call.**
  - Was: `From: "<sip:evil@attacker.test>" <sip:alice@real.test>` read as `evil` at `attacker.test`.
  - Effect: reports, scanner detection and the linter read the real URI ([RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1)).
  - Effect: a `\` escaping a multi-byte character no longer panics; an unterminated quote yields nothing.

## [0.5.85] - 2026-08-07

### Fixed

- **The homepage's "Engineered for Production" tiles are clickable across their whole surface.**
  - Was: only a short label line answered a click, while the hover lifted the whole tile.
  - Effect: each tile is one link with a focus ring; the shipped binary stays the same as 0.5.84.

## [0.5.84] - 2026-08-07

### Added

- **The SIP conformance linter has CLI flags: `--lint` and `--lint-fail-on <severity>`.**
  - Effect: `--lint` prints every finding with its rule id and RFC section, and leaves the exit code alone.
  - Effect: `--lint-fail-on` exits 3 when a finding reaches the severity, distinct from a crash (1) or a usage error (2).
  - Limit: `--lint-fail-on` requires `--lint`; `--cores` runs the same gate and prints the same summary.
- **`--token-scope read` mints a read-only MCP token.**
  - Effect: the token reaches only `readOnlyHint` tools; `shutdown_server`, `open_capture`, `export_capture`, `export_audio` and `save_findings` refuse.
  - Limit: refused for the `api` audience; stdio and unauthenticated loopback remain full authority.
- **`--mcp-max-concurrent N` caps concurrent MCP tool calls (default `100`, `0` = unlimited).**
  - Effect: a call that cannot take a slot at once gets a `-32000` refusal a client may retry; nothing queues.
  - Limit: the cap is server-wide, not per-session, and covers stdio and HTTP alike.
- **Every MCP tool call writes one audit line under the `mcp_audit` target.**
  - Effect: it carries tool, request id, caller, outcome (`ok`, `tool_error`, `refused`), elapsed milliseconds and bounded arguments.
  - Effect: the caller is `stdio`, or the HTTP peer address with `bearer-verified` or `unauthenticated`.
- **A truncating `--snaplen` feeding `-O` or `--retain-audio` prints a warning.**
  - Effect: the `-O` warning says the analysis holds and only the written file is short.
  - Effect: the `--retain-audio` warning names `export_audio`, since exported audio is short or corrupt for truncated packets.
  - Limit: `-I` reads and the 65535-byte default never see it.
- **Frame pointers reach `--json` messages, `--cores` runs and the text `--report`.**
  - Effect: each `--json` message carries `frame`, the `<source>#<ordinal>@<digest>` string `--show-frame` accepts, omitted when absent.
  - Effect: `--cores` dialogs carry the same verifying pointers as a single-threaded run; before, `first_frame` stayed empty.
  - Limit: the text `--report` has a `Frame:` line; the markdown and JSON report formats do not carry it yet.
- **Lint findings cite their frame, and MCP `show_evidence` turns a pointer back into bytes.**
  - Effect: `lint_dialog` attaches `frame_ref`; a message with no pointer produces no key at all.
  - Effect: `show_evidence` reports `verified`, `unverified` (no digest) or `unresolvable` with a reason; it resolves only the file name, inside the file root.
- **`capture_status` reports the SIP that `--portrange` skipped, and the busiest skipped ports.**
  - Was: its answer stayed the same with a third of the SIP never analyzed; one corpus lost 1,401 of 3,712 dialogs.
  - Do: pass the named ports to `--portrange`.
- **A stream carrying more payload than its codec can produce says so.**
  - Was: two copies of one capture in one `-I` set reported a PCMU stream at 128 kbit/s with no warning.
  - Effect: the notice names duplicate input as the common cause, not the certain one; sipnab removes no duplicates.
  - Limit: silent for unknown and variable-rate codecs, spans under 500 ms and single-packet streams; the tolerance is 15%.
- **The linter reports the [RFC 7329](https://www.rfc-editor.org/rfc/rfc7329.html) legacy Session-ID form as an interop notice.**
  - Effect: cited to [RFC 7989 section 11](https://www.rfc-editor.org/rfc/rfc7989.html#section-11), not as a MUST violation of [section 5](https://www.rfc-editor.org/rfc/rfc7989.html#section-5).
  - Effect: a half-populated Session-ID correlates one way only, so a call across a B2BUA can read as two calls.

### Changed

- **BREAKING: MCP audio retention for `export_audio` needs `--retain-audio`.**
  - Was: every `--mcp` run held decoded call audio in memory, whether or not anything called `export_audio`.
  - Do: add `--retain-audio` to a server that calls `export_audio`; it requires `--mcp`, and without it the tool refuses.
  - Limit: the TUI's F2 WAV export keeps its own retention decision.
- **BREAKING: `active_call_count` counts calls in `InCall` only.**
  - Was: it counted dialogs in six active states, SUBSCRIBE dialogs among them.
  - Effect: the old number is `active_dialog_count`; MCP `stats` and REST move to `schema_version` 2.
  - Effect: REST `/v1/stats` gains `dialogs.in_call`; Prometheus gains `sipnab_dialogs_active` and `sipnab_calls_active`.
  - Effect: the TUI statistics pane shows "Active Dialogs" and "Calls In Progress".
- **`--limit` help says it bounds dialogs over the whole run, not concurrent ones.**
  - Effect: completed dialogs stay, eviction takes the oldest first, and a multi-file set feeds one store.
- **SIP detection on the TCP, WASM, HEP and TLS paths uses the parser's method rule.**
  - Effect: a request with any RFC 3261 token method counts as SIP; RTP still does not.

### Fixed

- **A capture beginning mid-dialog with a 486 or another response records that outcome.**
  - Was: sipnab dropped the first message's state change, so the call read `Trying` hours after it ended.
  - Limit: a leading `CANCEL` or `BYE` request still leaves the dialog at `Trying` in this release.
- **`--markdown` works with `--report`.**
  - Was: the output stayed byte-identical; the markdown form carries the full Call-ID, the text form 30 characters.
- **Embedded TLS secrets from any file of an `-I` set decrypt the set.**
  - Was: only the first `-I` argument reached the decryptor, so keys in a later file left its TLS encrypted silently.
- **`--wireshark` and `--tshark-filter` refuse a multi-file `-I` set, naming every file.**
  - Was: the emitted `tshark -r` command opened only the first file while filtering on Call-IDs from all.
- **The TUI f-key bar advertises F9 as `Unfilter`, adds `N Addrs`, and fits its row.**
  - Was: it read `F9 Addrs` for a key bound to clearing the filter, and clipped items such as `F7 Filte`.
  - Effect: call-list tiers sit at 62 / 94 / 112 / 142 columns; the call flow threshold moves 120 → 126.
- **The TUI's BPF slot marks a live-capture filter after an in-session open.**
  - Effect: `[live capture]` follows the expression once the mode reads `Offline (<file>)`, since the live capture still runs.

## [0.5.83] - 2026-08-05

### Added

- **Two RFC 7989 Session-ID lint rules.**
  - Effect: `SIP-7989-5-SESSION-ID-MALFORMED` fires when a half is not 32 characters of `[0-9a-f]`.
  - Effect: `SIP-7989-5-SESSION-ID-UPPERCASE` fires on uppercase hexadecimal, which [RFC 7989 section 5](https://www.rfc-editor.org/rfc/rfc7989.html#section-5) rules out.
  - Limit: sipnab still correlates on an uppercase half; the catalog grows from 29 rules to 31.
  - Docs: [SIP conformance rules](docs/sip-lint-rules.md)

### Changed

- **BREAKING for scripts: a capture that does not finish exits 1.**
  - Was: a set of files with a capture error printed a whole-looking report and exited 0; `--cores` exited 1.
  - Effect: reports still print above the failure; a clean shutdown by stop signal still exits 0.
- **BREAKING for scripts: `--cores` refuses a BPF filter that fails on a later file.**
  - Was: when the filter did not compile against a member, it skipped that file and answered from the rest.
  - Effect: the refusal names the file and how much of the set it read before stopping.

### Fixed

- **The TUI's BPF filter slot shows the effective filter.**
  - Was: the slot was blank in every session.
  - Effect: it shows the expression handed to libpcap, generated or typed; a long one ends in an ellipsis.
- **Left and right arrows in the message detail pane say why they cannot scroll.**
  - Was: with wrapping off and no line overflowing, a press did nothing and said nothing.
- **The automatic label fit no longer undoes an explicit pane resize.**
  - Effect: once the operator sets the split, it stays where they put it.
- **The fault model no longer calls a fatal capture error a clean exit.**
  - Was: it said "logged, clean exit", written when that meant exit 0.
  - Docs: [sipnab — fault model](docs/fault-model.md)

## [0.5.82] - 2026-08-05

### Fixed

- **`-N --metrics` binds the metrics endpoint.**
  - Was: headless runs parsed, validated and refused an unsafe address, then bound nothing.
  - Limit: `--cores N` warns, since that mode exits before a scrape could land.
- **`--cores` reports what it read the way the single-threaded path does.**
  - Effect: the two readers share one tally, so their summaries cannot drift.
- **Below about 62 columns the TUI call list renders no zero-width identity columns.**
  - Effect: the narrow layout drops those columns rather than drawing them empty.
- **The published site's CSP adds `script-src-attr 'none'`.**
  - Effect: it closes the injected event-handler class on the site.
- **Example config and counts match the source.**
  - Effect: `contrib/sipnabrc.example` no longer sets `buffer = 16`, a quarter of the default, under a comment saying "raise".
  - Effect: the docs count 31 MCP tools, 30 DSL fields and 13 features.

### Removed

- **Library: `VerificationStatus::{Valid, Invalid, NoCert}`, `tui::run_tui` and `App::filter_dialog_state(_mut)`.**
  - Effect: none had a caller; a downstream match on the `#[non_exhaustive]` enum gets a warning, not an error.

### Security

- **DTMF digits no longer reach the log in cleartext.**
  - Effect: the decoder masks the value with `x`, since `*` is RFC 4733 event code 10.
  - Do: cleartext needs both `--dtmf-cleartext` and `SIPNAB_LOG` at debug.
- **`--stir-shaken` help says sipnab decodes the PASSporT and checks no signature.**
  - Was: it read "Validate STIR/SHAKEN identity headers", so a forged Identity header looked validated.
- **MCP fences capture-derived free text in `⟦untrusted-capture-data⟧` markers.**
  - Effect: identifiers stay verbatim, and payload text cannot forge the fence.
  - Effect: a provenance note follows as the LAST content block, so `content[0]` is still the payload.
- **Every MCP tool declares what it does.**
  - Effect: all 31 carry annotations: 26 `readOnlyHint`, and five writes with `destructiveHint` and `idempotentHint` set explicitly.

## [0.5.81] - 2026-08-04

### Added

- **The `find_correlated` MCP tool follows a call across an SBC.**
  - Effect: every response names the strategy that matched and carries `identifier_match`, not just a score.
  - Docs: [MCP server](docs/mcp.md)
- **RFC 7989 `Session-ID` and RFC 8866 SDP origin correlation.**
  - Effect: Session-ID matches the non-nil halves as a set, since they swap perspective across an SBC; `nil` never matches.
  - Effect: the SDP origin match compares the whole uniqueness tuple, never `sess-id` alone, and ignores `sess-version`.
- **The `save_findings` MCP tool records an agent's conclusion.**
  - Effect: it is the first write verb on sipnab's network surface, and it is off by default.
  - Do: enable it with `--mcp-allow-save-findings`.
  - Limit: no tool, query or analysis can read a finding back.
- **`capture_identity.node` names which box answered.**
  - Effect: every answer carries it, so an agent querying an SBC and two PBXes knows which box saw a fact.
  - Do: set it with `--node-name` or `[capture] node_name`; it defaults to the hostname.
- **`capture_health` reports clock discipline from `adjtimex(2)`.**
  - Effect: `synchronized`, `max_error_us`, `est_error_us` and `available`; `find_correlated` adds it as `timing_clock` for a time-based match.
- **A federated-tracing walkthrough, and a diagram for each MCP section.**
  - Effect: ask the SBC first, read the strategy before the tree, and know what federation cannot prove.

### Fixed

- **The docs say `--metrics` does nothing in headless mode in this release.**
  - Effect: the defect itself stays open in this release.

## [0.5.80] - 2026-08-04

### Added

- **Tunnel decapsulation for SIP inside twelve encapsulations.**
  - Effect: MPLS, NSH, PPPoE Session, PBB I-TAG, MACsec, legacy QinQ (`0x9100`), GRE TEB, GTP-U, VXLAN, GENEVE, Teredo and AH.
  - Effect: link types `DLT_NULL` (0) and `DLT_LOOP` (108) join the four already supported.
  - Limit: UDP-encapsulated ESP (4500) and encrypted MACsec read as encrypted; sipnab refuses L2TPv3 over UDP outright.
  - Docs: [Encapsulations](docs/encapsulations.md)
- **`--capture-tunnels[=<PORTS>]` captures UDP-tunneled SIP live, opt-in.**
  - Effect: BPF cannot reach the inner port of a variable-length GTP-U header, so this covers those tunnels.
  - Limit: it captures everything on those ports; the default path warns and names the flag.

### Changed

- **BREAKING (library): `start_metrics_server` returns `(SocketAddr, JoinHandle<()>)`.**
  - Do: unpack the returned tuple; the CLI stays the same.
  - Effect: a caller learns the port the OS assigned for `--metrics 127.0.0.1:0`.
- **The auto-generated live-capture filter matches encapsulated SIP.**
  - Was: `portrange 5060-5061` matched 0 of 32 frames on a PPPoE link; it now matches 32.
  - Limit: on `SLL`/`SLL2` only untagged traffic matches; name a real interface instead.
  - Docs: [Troubleshooting](docs/troubleshooting.md)

### Fixed

- **sipnab counts frames it cannot decode, by reason, and says so.**
  - Was: such a capture printed `No SIP traffic found.`, like one that truly held no SIP.
  - Effect: the count reaches the run summary, `--report`, `--json`, `/v1/stats`, MCP `stats` and Prometheus.
  - Effect: across 62 real captures, 19 files held 5,653 undecodable frames, none visible before.
- **`--cores` no longer invents a host pair from a legacy QinQ frame.**
  - Was: the shard peek read at an offset short of a `0x9100` tag and built addresses from TTL and checksum bytes.
- **The Ethernet tag walk has a cap.**
  - Was: a 64 KB frame of repeated tags walked about 16k iterations; the cap matches `etherparse`'s.
- **MPLS refuses label stacks the defining RFCs forbid.**
  - Effect: a bottom Router Alert ([RFC 3032 section 2.1](https://www.rfc-editor.org/rfc/rfc3032.html#section-2.1)), ELI ([RFC 6790 section 4.2](https://www.rfc-editor.org/rfc/rfc6790.html#section-4.2)) or GAL ([RFC 5586 section 4.2](https://www.rfc-editor.org/rfc/rfc5586.html#section-4.2)).

## [0.5.78] - 2026-08-04

### Fixed

- **The call list truncated SIP methods, and the fix for that had never
  reached a screen.**
  - The homepage Search tab clipped every method to six characters.
  - So `REGISTER`, `PUBLISH` and `SUBSCRIBE` each lost their tail.
  - The Method column was widened to nine cells in July, precisely so
    `SUBSCRIBE` would fit.
  - A test asserted that continuously.
  - It was green for the entire time the defect was visible.

  - A `Constraint` is a *request*, not a rendered width.
  - The four flexible columns over-claimed the row.
    - The eleven-cell floor on the address columns, plus the four-cell floors
      on From and To, could total more cells than the row has.
  - Ratatui charges an over-subscribed layout's whole deficit to one column.
  - It picks a fixed one: Method.
  - So widening Method could never show up on screen.
  - The constraint was honest, and the pool was not.
  - From, To, Source and Destination now reserve their floors before the
    address columns are sized.
  - The remainder is exact rather than saturating.
  - So every cell handed out is one the row owns.

  - The committed TUI snapshots had been recording the truncation as correct
    output: `Metho`, `INVIT`, `Destinati`, `+0.000`.
  - Even the column header and the six-character `INVITE` were clipped.
  - A new gate walks every terminal width from 61 to 200.
  - It fails if the columns plus their spacing exceed the row.
  - Reinstating the old arithmetic fails it.
  - The same change leaves the original Constraint-based test green.
  - That is exactly the gap that let this ship.

### Added

- **A benchmark harness for the live capture path** (`bench/live-capture.sh`).
  - The capture work in 0.5.76 shipped throughput claims.
  - Those claims were reasoned from syscall counts and ring arithmetic, never
    measured.
  - This is the instrument that can settle them.
  - It replays a synthetic corpus through a `veth` pair in a private network
    namespace.
  - It reads sipnab's own counters.
  - It accepts no capture path.
    - That is not a denylist.
    - There is no argument through which one could be supplied.
  - It generates its corpus itself.
  - Two controls gate every result:
    - A canary proves the capture point can observe anything at all.
      - A down link reports zero packets and zero drops, exactly like a
        flawless run.
    - A calibration proves the drop counters can move at all.
  - 371 assertions run without root, without a namespace and without a capture
    device.

  - **Nothing has been measured with it yet.**
  - Every performance claim in the documentation remains reasoned rather than
    measured.

### Changed

- The demo recordings are rendered against a binary built from the tree.
  - The render refuses on a version mismatch.
  - They were previously rendered against whatever `sipnab` happened to be
    installed.
  - That is how a fix merged in July was still absent from the published
    screenshot in August.

- The acceptance criterion for capture-loss measurement is corrected in
  `docs/research/capture-performance.md`.
  - It called for `ethtool -S <iface> | grep rx_dropped`.
  - That is unsatisfiable on the harness interface.
  - The `veth` driver exposes no such counter.
  - The harness reads the counters that exist, and says which they are.

## [0.5.77] - 2026-08-03

**0.5.76 was never published**

- So this release carries its entry as well as this one.
- Read both.
- The capture-sizing work described under 0.5.76 reaches users here for the
  first time.

Both fixes below came out of reviewing that capture work before releasing it.

- Both are the same shape: a value computed correctly and then either not
  applied or not reported.
- Each had a test that passed throughout.
- Each test asserted the decision rather than its effect.

### Fixed

- **Every batch run buffered RTP audio that nothing in it could read.**
  - `StreamStore` arms payload retention by default.
  - That is right for the TUI. Its stream-detail view plays a stream straight
    out of that buffer.
  - The batch path then read `if audio_retention_wanted(&cli) { set(true) }`
    with no `else`.
  - A one-armed `if` cannot switch off something already on.
  - So the condition gated the operator *notice*, and never the behavior.
  - Only the MCP `export_audio` tool consumes those buffers in batch mode.
  - So every run without `--mcp` retained frames for a reader that did not
    exist:
    - up to 1500 frames per stream,
    - across up to 50,000 streams at the defaults,
    - bounded per frame only by `--snaplen`.
  - It stayed invisible, because the auto-generated filter is
    `portrange 5060-5061`.
  - No RTP reaches the store to retain.
  - It would have armed the moment an operator widened the filter to capture
    media.
  - That is the first thing anyone does when they want audio.

- **The packet-drop warning told operators the buffer default was 2 MiB after
  it became 64.**
  - The number in that message is the one an operator acts on.
  - It named a figure 32x below the truth.
  - Someone dropping packets at the default read that they were on a small ring
    with obvious headroom.
  - So the suggested remedy looked untried.
  - The real causes went unexamined: interface drops, snaplen, an over-broad
    filter.
  - The warning now reports the ring this run actually received.
  - That is not always the one requested:
    - The open walks a ladder that halves to a 2 MiB floor when the kernel
      refuses.
    - Past `MAX_BUFFER_MB` (2047, the last whole MiB that fits a positive C
      `int`), the request and the allocation diverge.
  - Both the reported figure and the byte count libpcap receives now derive
    from one clamp.
  - So the message cannot name a buffer that was never allocated.

### Internal

- The pre-push hook runs Vale and codespell.
  - Those are the two CI-blocking prose gates that no cargo command builds.
  - Both reddened `main` on 2026-08-03:
    - twelve passive-voice errors,
    - then two misspellings.
  - Each was found only after a push.
  - A missing tool reports `NOT CHECKED`, and never a pass.
  - That is the same principle as the corpus gate.
  - A check that goes quiet when its tool is absent is worse than no check.
    Green then means nothing.
- Both fixes above added the observable their absence had hidden:
  - `StreamStore::audio_capture()`,
  - and a `drop_warning()` that returns the text, instead of logging it from
    behind a once-per-run latch.
  - We verified both new tests by reinstating the original defect.
  - They fail, while the old tests stay green.
- The capture-performance roadmap no longer describes the 2 MiB default and the
  fixed-size packet channel as current.
  - It cites symbols rather than line numbers.
  - All of the line numbers had rotted.

## [0.5.76] - 2026-08-03

Not released.

- There is no `v0.5.76` tag and no GitHub release for this version.
- These changes first shipped in 0.5.77.

### Fixed

- **A capture that lost packets said nothing about it.**
  - libpcap has reported kernel-ring and interface drops through
    `pcap_stats()` since forever.
  - sipnab never called it.
  - So a run that dropped half the wire produced the same confident report as a
    complete one.
  - Every conclusion downstream inherited the gap silently.
    - Examples: a dialog that "never got a 200", a stream "losing 4%".
  - That is the worst failure a capture tool has.
  - sipnab now:
    - polls the counters on a timer,
    - warns on the first drop,
    - summarizes them at exit,
    - and carries them into `/v1/stats`, the MCP `stats` tool and Prometheus.
  - They sit alongside the invalid-timestamp count, which had the identical
    gap.
    - A run with unusable pcap timestamps has unreliable post-dial delay,
      jitter and MOS.
    - No surface said so.
  - They stay three counters rather than one total, because the remedies
    disagree:
    - A kernel drop wants a bigger buffer.
    - A bigger buffer cannot recover an interface drop.
    - A bad timestamp loses no packet at all.

- **`-B/--buffer` was documented in MiB and implemented in megabytes, and went
  negative past 2047.**
  - The multiplier was decimal.
  - So every value handed to libpcap was ~4.8% smaller than the one asked for.
  - The product was cast to a C `int` unbounded.
  - So `--buffer 2148` reached `pcap_set_buffer_size()` as −2,146,967,296.
  - It is a MiB multiplier now, on saturating arithmetic.
  - It is clamped to the largest whole MiB that fits a positive `i32`.
  - It is page-aligned for 4, 16 and 64 KiB pages.

- **The receive loop waited for packets it already had.**
  - `poll(2)` ran before every packet.
  - That included when the mmap'd ring still held data.
  - The wait moved to the ring-empty path.

- **`--cores N` on a live source silently ran on one core.**
  - `--cores` selects offline parallel reconstruction.
  - That needs the whole file up front.
  - So a live device and `--multi-device` fall through to the single-threaded
    path.
  - That is correct, and until now it happened without a word.
  - An operator sizing a host on its core count was doing it on a false
    premise.
  - It warns.
  - It does not refuse. The output is complete, and only the parallelism is
    missing.

- **`architecture.md` said active responses "run in an isolated child".**
  - They run in a thread, and have since D15 was written.

### Changed

- **The kernel capture buffer defaults to 64 MiB instead of 2 MiB.**
  - 2 MiB holds a few milliseconds of a busy trunk.
  - A larger fixed default can fail where a smaller one worked: a constrained
    host, a locked-down container.
  - So the open halves down a ladder to a 2 MiB floor.
  - It reports the size it actually got.
  - A bigger default must never turn a working capture into a failing one.

- **The per-packet critical section no longer forks, locks or writes.**
  - `--on-dialog-exec`, `--on-quality-exec` and `--alert-exec` each reached
    `Command::spawn()`.
  - That is a real `fork`/`exec`: hundreds of microseconds, against a
    per-packet budget of hundreds of nanoseconds.
  - It happened while both store write locks were held.
  - The alert engine's own lock was taken as a third beneath them.
  - That ordering rule was written down nowhere.
  - Per-message output went straight at the stdout sink.
  - That put `write(2)` in there too.
  - All three are now decided under the guards, where they need the store.
  - They are performed after the guards drop, where they do not.
  - Rate-limit budgets, queue-depth caps and child reaping are unchanged.
  - A decision parked between the two is declared to the rate window.
  - So `--exec-rate-limit N` still means N.

### Security

- **`$SIPNAB_AUDIO_PLUGIN` was `dlopen`ed ahead of the trusted paths.**
  - An environment variable selected native, unsandboxed code.
  - That code ran in a process holding TLS key material, bearer tokens and the
    capture handle.
  - That included when the process had gained `cap_net_raw` at `execve`.
  - So it had inherited its environment from an unprivileged invoker.
  - It is tried last now, and only when all of these hold:
    - the process gained no privileges at exec,
    - the file is a regular file owned by root or the invoker,
    - the file is not group- or world-writable,
    - and it sits in a directory that is not either.

### Added

- **`docs/tuning-capture.md`** — it covers:
  - how to size the ring,
  - how to read the drop counters,
  - how to tell a kernel drop from an interface drop,
  - and why `any` costs what it costs against named interfaces.

- **netmap in the static musl builds.**
  - libpcap moves to 1.10.6.
    - That is the first release that reports netmap in `pcap_lib_version()`.
    - So its presence can be asserted rather than assumed.
  - The image build fails if `pcap-netmap.o` is not in the archive.

**Not measured.**

- The throughput changes here are reasoned from syscall counts and libpcap's
  ring arithmetic.
- Nobody benchmarked them against a live NIC at line rate.
- The drop counters added above are the instrument that measurement needs.

## [0.5.75] - 2026-08-03

### Added

- **A frame read from a capture can be named, and the name can be followed
  back to the bytes.**
  - sipnab tells you things like these:
    - a call failed because the far end never answered,
    - a stream lost 4% of its packets,
    - a message violates RFC 3261.
  - Each is drawn from specific bytes in a specific capture.
  - Until now, none of them said which bytes.
  - That is fine while the reader is the person holding the capture.
  - It stops being fine the moment the conclusion travels into a ticket, a
    mail to a carrier, or an agent's context.
  - There it becomes an assertion with nothing behind it.
  - The problem was never that sipnab is wrong. It is that sipnab could not be
    checked.

  - Every frame read from a file now carries a pointer, rendered
    `<source>#<ordinal>`.
  - `capture::resolve` follows one back to the frame.
  - The ordinal counts within ONE file, rather than across the run.
  - So the same frame keeps its name however the run was invoked: read alone,
    as a directory, or as the second of a glob.
  - A run-global counter would have been simpler and useless.
  - Two runs could then never be compared.

  - Following a pointer has four outcomes, and never blurs them:
    - The frame is there and its digest matches.
    - The frame is there and no digest was recorded to check.
    - The frame is there and the digest DIFFERS.
    - The frame is not there at all.
  - The third refuses rather than returning bytes.
  - A pointer that resolves to the wrong frame is worse than no pointer.
    - It manufactures confidence.
    - Naming the wrong input file in an exported pcapng did exactly that.
  - A reader cannot otherwise detect "the capture was rotated since this
    pointer was made".
  - `Unverified` stays a distinct answer from `Verified` for the same reason.
    - "nobody checked these bytes" and "these are the bytes the finding was
      about" are different statements.

  - Digesting every frame costs nothing measurable: 0.41s against a 0.42s
    baseline over a 100 MB capture.
  - It uses FNV-1a rather than `DefaultHasher`.
    - Its output is explicitly unstable across Rust releases.
    - It would silently stop verifying valid frames after a toolchain upgrade.

  - Nothing emits these pointers yet.
  - `docs/design/packet-provenance.md` sets out the remaining stages.

- **Three more conformance rules: the dialog target, and reliable
  provisionals.**
  - A 2xx answer to `INVITE` with no `Contact` ([RFC 3261 section 12.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-12.1.1)).
    - It creates a dialog with no remote target.
    - So the call answers, and then cannot be acknowledged or hung up cleanly.
  - A provisional demanding `100rel` with no `RSeq` ([RFC 3262 section 3](https://www.rfc-editor.org/rfc/rfc3262.html#section-3)).
    - It asks its receiver to acknowledge a response it cannot name.
  - A reliable provisional the dialog never acknowledged with a `PRACK`
    ([RFC 3262 section 4](https://www.rfc-editor.org/rfc/rfc3262.html#section-4)).
    - The caller hears that as ringing that never becomes a call.

  - The `PRACK` rule is the first dialog-scoped rule with a truncation guard.
  - A capture is a window, not a transcript.
  - The naive version fires on every dialog whose file stopped between the
    provisional and the acknowledgment.
  - It reports only where the capture already proved it saw the rest.
    - The dialog carries a final response to the `INVITE`.
    - So an absent `PRACK` is genuinely absent, rather than off the end of the
      file.

  - The `Contact` rule immediately caught three of this repository's own
    fixtures.
  - They claimed to be conformant calls while answering `INVITE` without a
    `Contact`.
  - The fixtures were wrong, and are fixed.

  - Corpus evidence does not say the same thing for all three.
  - The `Contact` rule is well exercised.
    - There are 1,989 2xx answers to `INVITE`, every one carrying a `Contact`.
    - So the rule reaches its own code path 1,989 times, and declines each
      time.
  - The two RFC 3262 rules are not exercised.
    - The corpus holds exactly one reliable provisional and one `PRACK`.
    - The rules page says so, rather than presenting their zero as a
      measurement.

- **RFC 4028 session timers, four rules.**
  - The linter knew nothing about session timers.
  - They are a routine interop breaker.
  - A call that drops at exactly 30 minutes is almost always a refresher nobody
    claimed.
  - All four read one message on its own.
  - So a message linted alone still settles them.
  - The rules:
    - `Session-Expires` below the `Min-SE` carried beside it ([RFC 4028 section 7.1](https://www.rfc-editor.org/rfc/rfc4028.html#section-7.1)).
      - It contradicts itself inside a single request.
      - It draws a 422 from any UAS honoring the floor.
    - `Session-Expires` and `Min-SE` each below the 90-second minimum ([RFC 4028 section 4](https://www.rfc-editor.org/rfc/rfc4028.html#section-4),
      [section 5](https://www.rfc-editor.org/rfc/rfc4028.html#section-5)).
    - A 2xx answer to `INVITE` that negotiates a timer without naming a
      refresher ([RFC 4028 section 9](https://www.rfc-editor.org/rfc/rfc4028.html#section-9)).
      - There, both ends can end up believing the other refreshes.

  - The [RFC 4028 section 9](https://www.rfc-editor.org/rfc/rfc4028.html#section-9) citation was checked against the table of contents in RFC 4028,
    rather than recalled.
  - The check earned itself.
    - The behavior sections run 7 UAC, 8 Proxy, 9 UAS.
    - The recollection put UAS at [section 8](https://www.rfc-editor.org/rfc/rfc4028.html#section-8).
    - That would have sent readers to the proxy's rules about the same header
      field.

  - All four report zero against the local corpus.
  - We took that number apart rather than trusting it.
    - The corpus carries 1,849 messages with `Session-Expires`.
    - 471 of them are 2xx answers to `INVITE`.
    - Every one of the 471 names a refresher.
    - So the rule reaches its own code path 471 times, and declines each time.
  - Nothing in the corpus sits below the 90-second floor either.
  - Silence with evidence behind it, rather than a rule that cannot fire.

- **The linter's suppression file exists now, and it cannot hide silently.**
  - `LintConfig::suppress_list` parsed the file *shape*.
  - Nothing loaded a file, or exposed a way to name one.
  - So the `.sipnablint` a CI user needs on day one was a parser with no
    reader.
  - That is the same parsed-and-never-consumed shape as two things this cycle
    already fixed: the RTCP Extended Reports and the Prometheus counters.

  - sipnab now looks for a `.sipnablint` beside the capture.
  - It climbs toward the project root.
  - It stops at the nearest ancestor holding a `.git`.
  - A capture living outside any project adopts nothing from above itself.
    - Examples: a corpus mount, a shared drop, `/tmp`.
    - Inheriting a stranger's suppression list would switch off rules nobody
      here turned off.
    - The run would come back clean for a reason four directories away.
  - `lint_dialog` and `validate_message` take a `suppression_file` that
    overrides the search outright.
  - If sipnab cannot open a file it names, sipnab refuses it.
  - It does not quietly lint with every rule on.

  - Every response now carries `suppressions` and `findings_withheld`,
    **including when every number is zero**.
    - The first is the file applied, its patterns, and how many findings it
      silenced.

  - A response with no field and a response with zero are not the same claim.
    - The first says nothing about whether the run hid findings.
    - The second says it hid none.

  - The three reasons stay apart: `suppressed`, `below_severity`, `capped`.
  - They send an operator to three different places.
  - Making the suppressed count exact meant `FindingSink::wants` had to stop
    short-circuiting on suppression.
    - Skipping the rule saved the work.
    - It also destroyed the only thing that could count its findings.
    - So a suppressed rule now runs, and the sink drops and counts the result.
  - `capped` remains a lower bound, and says so.
    - A rule may stop once it hits the cap.
    - Nothing can count what it never raises.

- **The conformance linter is reachable from an agent.**
  - 0.5.74 shipped the linter as a library module, with 83 unit tests and
    corpus-measured hit rates.
  - It registered no MCP tool for it.
  - The capability existed and nothing could call it.
  - That is the same shape as two earlier defects:
    - the RTCP Extended Reports that were parsed and dropped,
    - and the Prometheus metrics that were declared and never incremented.
  - Three tools close it:

  - `lint_dialog` runs the whole catalog against one call, media included.
    - Its description gives the model the declaration-versus-observation rules
      first.
    - Those are the ones no other tool can run:
      - SDP declaring PCMU on payload type 0 while the wire carries payload
        type 8,
      - RTP arriving on a port no `m=` line advertised,
      - `sendrecv` negotiated with media flowing one way.
  - `validate_message` checks one message by index.
  - `explain_rule` turns an identifier back into its catalog entry, with a link
    to the cited section.
    - The identifier can come from a finding, a CI log or a suppression file.

  - Findings cross the wire exactly as the library shapes them.
  - `rfc` and `section` are separate typed fields, rather than folded into the
    explanation.
  - That is the whole point of the shape.
  - An agent quotes [RFC 3264 section 6.1](https://www.rfc-editor.org/rfc/rfc3264.html#section-6.1)
    out of the data, instead of inventing a section number that reads
    plausibly.

  - `rulesets` narrows a run in one of two ways:
    - by catalog name (`all`, `must`, `rfc`, `interop`, `observation`,
      `syntax`),
    - or by the RFC a rule cites (`rfc3261`, `rfc3264`, `rfc4566`, `rfc3551`,
      `rfc5761`).
  - Only RFCs the catalog really cites parse.
    - `rfc3621` is one transposition from `rfc3261`.
    - Accepting it would have selected nothing.
    - It would have returned an empty finding list that reads as a clean call.

  - Every response names the rules the run could not evaluate, grouped by
    reason.
  - A rule that found nothing and a rule that never ran leave identical finding
    lists behind.
  - Only that field separates them.
  - `OBS-5761-5.1.1-RTCP-MUX-UNANSWERED` is named there on every call:
    - The stream store folds an RTCP report into the stream it describes.
    - It keeps no record of the endpoint pair the report arrived on.
    - That is exactly what [RFC 5761](https://www.rfc-editor.org/rfc/rfc5761.html) section
      5.1.1 asks about.
    - So no MCP tool can raise it yet.

  - Measured over the local corpus:
    - 24,062 dialogs across 60 captures,
    - every one linted and message-checked through the MCP surface,
    - with zero tool errors.

### Changed

- **The homepage advertises the binary size the artifact actually is.**
  - The v0.5.74 release build tripped its own honesty gate.
  - The musl binary is 10,926,024 bytes against a 10 MB ceiling.
  - So the claim moves to 12 MB, rather than the number being hidden.
  - The change covers:
    - the homepage,
    - the architecture tile,
    - `install.md`,
    - the build page,
    - and the WASM plugin design note.

- **`docs/sip-lint-rules.md` is on the website.**
  - It was registered in the wiki generator and not the site one.
  - So a reader following the rule catalog out of the MCP tool reference left
    the site for a GitHub blob URL.

### Fixed

- **The documented `problems` alias no longer names a field `--filter`
  refuses.**
  - `rtp.orphaned` was withdrawn as a DSL field.
    - It asked whether a stream *belonging to this dialog* was orphaned. That
      is a contradiction.
    - So it matched nothing anywhere, while `NOT rtp.orphaned` matched
      everything.
  - But `docs/examples.md` and the site cookbook both still spelled it out
    inside the `problems` alias.
  - So the published documentation promised a broader sweep than
    `--filter problems` performs.
  - It named a field that exits 2.
  - Anyone building on the quoted expression got an error listing fields that
    do not include what they had just copied.
  - A gate now compares the quoted expansion in both documents against
    `expand_alias` itself.

- **A pcapng frame names the capture file it actually came from.**
  - Consider reading a set — `-I a.pcap -I b.pcap`, a directory, a glob — and
    writing `--pcapng`.
  - That recorded a SINGLE Interface Description Block, named after the FIRST
    input.
  - Every Enhanced Packet Block pointed at it.
  - So frames read out of the second file claimed, in the exported file's own
    metadata, to come from the first.
  - Nothing looked wrong:
    - the file opens,
    - the frame count is right,
    - and a reader has no reason to doubt it.
  - That is worse than recording no source at all, because an exported pcapng
    is evidence.
  - Each input now gets its own IDB.
  - Each frame references the one it came from.
  - This holds for repeated `-I`, a directory and a glob alike.

- **ICMP media findings reach the machine-readable surfaces.**
  - A finding could be recorded, attributed and printed on stderr.
  - Meanwhile `--report`, `--json-dialogs`, the REST dialog document and MCP
    all saw nothing.
  - That is evidence that reaches no consumer.
  - It is the same shape as the RTCP Extended Reports and the Prometheus
    counters this cycle already fixed.
  - On the reference corpus, the structured surfaces carried none of the
    findings stderr carried.
  - Each finding now travels with its attribution tier as a stable token.
    - A flow-level guess and an exact five-tuple match are not the same claim.
    - No surface may emit one without saying which it is.
  - A media flow is not a dialog. So the section is capture-wide.
    - A large share of these errors name no call at all.
    - Hanging them off dialogs would have hidden exactly those.

- **A hook that fails says so.**
  - `--on-dialog` and `--on-quality` are an automated-response path.
  - An operator wires one to a firewall command.
  - Seeing nothing in the log, they conclude the ban landed.
  - The reaper matched the child's exit status with a wildcard and discarded
    it.
  - So a command that exited 7 and one that exited 0 produced byte-identical
    output: silence.
  - Silence meaning "it worked" and silence meaning "it never worked" are the
    two answers an operator must never have to tell apart.
  - sipnab now reports exit status.
  - It also reports counts of:
    - what settled,
    - what never finished,
    - and what the rate limiter suppressed.

- **`--cores N` compacts and flags orphans, like the single-threaded path.**
  - The receive loop sweeps every five seconds of capture time.
  - The parallel path never swept at all.
  - So the two modes answered differently on the same input.
  - On one reference set, `--cores 4` reported no orphaned streams, where
    single-threaded reported 613.
  - A `final_sweep` now runs exactly once, after the merge, against the merged
    capture clock.
  - Per-worker sweeping would measure each fragment against its own clock.
  - Order matters and is pinned: orphan marking before compaction.
    - Compaction sheds the messages orphan detection reads.

- **The pre-commit hook names what failed.**
  - Clippy and the test run both printed `FAIL` and a "run it yourself" line.
  - So whoever hit it paid for a second full run of the same suite, just to
    learn the name of the test.
  - Until that run finished, they could not tell whether the break was theirs
    or already on HEAD.
  - Every failure path now:
    - prints the part of the capture that names the problem,
    - writes the whole capture beside it,
    - and stays bounded.
  - Readers read a wall of text on every commit as carefully as they read no
    text.

- **A generated docs page can no longer ship unreachable.**
  - Registering the rules page produced a published page that no nav pointed
    at.
  - It was reachable only by a URL nobody had.
  - The gate that existed covered `docs/internals/` only.
  - The first attempt to widen it read the header dropdown alone.
    - That passed while the page was missing from the sidebar.
    - Every reader inside the docs actually uses the sidebar.
  - `every_site_operator_page_is_in_every_docs_nav` now reads the generator's
    own page registry.
  - It requires an entry in all three navs:
    - the dropdown in `base.html`,
    - and the `nav_group` lists in `page.html` and `section.html`.

## [0.5.74] - 2026-08-02

### Added

- **An agent can open a different capture, and every answer says which capture
  it came from.**
  - The `open_capture` MCP tool loads another file from `--mcp-file-root`.
  - It replaces the dialogs and streams the server holds.
  - It needs `--mcp-allow-open-capture`, off by default.
  - The tool is registered either way.
  - So a refusal names the flag, rather than the tool going missing.

  - Two things had to exist first.
  - Both are reusable, rather than particular to this tool:
    - `capture_status`, `stats` and every paged whole-store response now carry
      a `capture_identity`.
      - It is a capture-instance id plus the dialog and stream generation
        counters.
      - Those counters were bumped on every mutation and exposed nowhere.
      - A poller can finally tell "the capture grew" from "this is a different
        capture, throw away your cursor".
    - The read runs on its own thread, rather than inside the handler.
      - The REST API and MCP share one runtime thread.
      - So a multi-gigabyte pcap read in a tool handler stopped every other
        client for its duration.
      - `capture_status.load` reports the packet count while it runs.

  - The tool refuses a live source outright.
    - A live capture's writer never finishes.
    - A second writer would race it for the life of the process.
  - It also refuses in two other cases:
    - while the current source is still filling the stores,
    - or while another load is running.
  - `server_capabilities` gained a `runtime` object.
  - It reports `--mcp-file-root`, `--mcp-allow-shutdown` and
    `--mcp-allow-open-capture`.
  - So an agent can check what a server permits, instead of discovering it by
    being refused.

- **A SIP conformance linter, led by the class only sipnab can check.**
  - Every other linter compares text against a grammar.
  - sipnab holds the media in the same process.
  - So it checks what the SDP *declared* against what the wire actually
    *carried*:
    - a payload type negotiated but not sent,
    - a media port advertised but not used,
    - `sendrecv` agreed and media flowing one way.
  - Across the local corpus, those fire 15, 43 and 1 time.
  - The RFC rules follow:
    - mandatory headers,
    - Content-Length disagreeing with the body,
    - the `z9hG4bK` cookie that identifies a pre-3261 stack on sight,
    - `To`-tag in an initial request,
    - ACK CSeq mismatch,
    - and the RFC 3264 answer rules.

  - Every finding carries its RFC section as a field, rather than as prose
    inside a string.
  - That is what lets an agent cite [RFC 3261 section 20.10](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.10) instead of
    inventing a plausible-looking one.
  - Rule ids are stable.
  - So a finding is suppressible in CI, and citable in a carrier ticket.
  - Documented in `docs/sip-lint-rules.md`.

- **RTCP Extended Reports are kept, as the far end's claim.**
  - The parser decoded all 19 VoIP Metrics fields.
  - The store dropped them.
  - Across the corpus that is 589 XR packets and 575 VoIP Metrics blocks.
  - They now land in the same provenance side-table the reception reports use.
  - Nothing overwrites sipnab's own jitter, loss or MOS with them.
  - `MosProvenance` gains a third category, `ReportedByEndpoint`.
    - It is distinct from both a grounded estimate and a placeholder.
  - The TUI shows them below everything measured.
  - It deliberately does not color them like a sipnab MOS.
  - So two numbers cannot read as one.

- **ICMP errors that quote media are visible.**
  - 3,262 quoting a SIP request were read.
  - 514 quoting anything else were parsed and dropped.
  - Attribution is tiered, and the tier is reported.
  - An exact 5-tuple match and a no-match guess are not equally strong claims.

- **A gate that every CLI flag reaches something that reads it.**
  - This project kept rediscovering flags that parse, validate, document
    themselves and do nothing.
  - The gate sweeps all 151.

### Changed

- **The MCP surface is described as it is, not as "read-only".**
  - That stopped being true when file export and shutdown landed.
  - The invariant that does hold is narrower: no tool alters the analysis an
    operator is reading.
  - Ending a session is visible.
  - Rewriting the evidence underneath someone mid-incident would not be.
  - The surface is 25 tools.

- **`--rtp-interval` says it is accepted and ignored.**
  - Periodic RTP statistics reporting is not built.
  - The flag stays, so an existing invocation keeps working.
  - sipnab warns when a value is passed.
  - The documentation taught "stats every 5 seconds" as a worked example.

- **`-t` describes what it does.**
  - It decodes DTMF and logs each digit.
  - Both documented examples showed it in modes that hide the log.

### Fixed

- **`export_audio` could never succeed.**
  - RTP payload retention was off for every MCP run.
  - So the tool decoded an always-empty buffer, for every call, in every
    capture, in every build.
  - Retention now follows whether the run can read it back.
  - sipnab states the memory bound at startup.

- **A mixed-link-type export mislabelled every frame.**
  - Consider exporting an Ethernet capture with a Linux SLL2 capture.
  - It exited 0 and wrote 235,769 frames that `capinfos` called Ethernet.
  - tshark found 7 SIP frames in them, against the source's 2,598.
  - Plain pcap now refuses, and names both link types.
  - pcapng represents it faithfully, and recovers all 2,605.

- **`--alert-exec` had no rate limit.**
  - A detector naming 180 peers spawned against all 180.
  - On a real capture, the fix took 231 spawns to 24, with every alert still
    firing.
  - All of the suppression came from the per-source cap, and none from the
    global one.
  - So a global-only limit would have changed nothing.

- **`--hep-send` says what a capture file forwards**, before it opens the
  file.
  - The export is byte-identical either way.

- **`-I` resolution says what it left out.**
  - Against a real corpus, sipnab read 15 files.
  - It said nothing about 122 more in three subdirectories.
  - Its line was identical to the one a complete read produces.

- **The dialog store reports what it shed.**
  - Three loss counters existed, and none had a consumer.
  - On the corpus, 402 messages were evicted.
  - Meanwhile the summary reported 103,234 and said nothing.

- **The Prometheus metrics move.**
  - They were declared, rendered, and never incremented.
  - Two reported a hard 0.

- **The MCP handshake names sipnab.**
  - Every client was told it had connected to "rmcp" and the rmcp crate
    version.

- **`capture_status` reads `source_exhausted` after `done`, not before.**
  - One answer could carry a finished load beside a stale flag.
  - So a poller that stopped on `done` waited for an update that never came.

- **`--exec-rate-limit` reaches `--alert-exec`**
  - The HEP destination is minted at the call site, rather than inside the
    constructor.

## [0.5.73] - 2026-08-02

### Added
- **ICMP errors quoting a SIP request are now evidence, not invisible.**
  - Consider a router answering "host unreachable" for an INVITE.
  - That is the most diagnostic packet a capture can hold.
  - It is a categorical statement that the far end is not there.
  - sipnab never looked inside ICMP at all.
  - Five corpus captures each lost about 26% of their SIP to it.
  - The deficits matched their ICMP counts exactly.

  - ICMPv4 ([RFC 792](https://www.rfc-editor.org/rfc/rfc792.html)) and ICMPv6 ([RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.html)) errors are parsed.
  - The quoted datagram is read as a *prefix* rather than a message.
  - The evidence is filed against the dialog by `Call-ID`.
  - It surfaces as the `icmp_unreachable` finding in `--json-dialogs`,
    `--report`, the REST API and MCP.
  - It also surfaces as a capture-wide line in the batch summary.

  - On one capture:
    - **97 dialogs gained a stated cause where none had one**
    - The SIP message total is unchanged at 1902.
    - A quote is evidence about a message, never a message.
  - The quote is truncated by design.
  - So a partial request is never counted as a complete one.
  - `unreachable_endpoint` and `reported_by` are kept distinct.
    - The reporter is usually a router in the path.
    - Blaming it sends an engineer to the wrong device.
  - `errors` is exact, while `samples` is capped.
    - 720 of 3,232 real errors fell past the sample cap.
    - So counting samples would have reported "8 times" for a peer that failed
      thirty.

### Fixed
- **Scanner detection flagged the carrier's own PBX and customer phones.**
  - The behavioral rules stood on a request rate.
  - Volume does not separate reconnaissance from operation.
  - A trunk sends OPTIONS keepalives by design.
  - On an ordinary 11-second carrier capture, the busiest "scanner" was an
    Asterisk PBX with 2,713 keepalives.

  - Both rules now require an **outcome the capture already holds**:
    - five or more refusals matched to a probe transaction by top-`Via`
      branch,
    - or five or more probes still unanswered after RFC 3261's T1.
  - Auth challenges and ordinary call outcomes are not refusals.
  - `5xx` blames the server.
  - A peer that completed a registration or a call needs four times either
    number.

  - Across ten captures of one trunk:
    - **25,738 scanner alerts became 21**
    - All are from User-Agent matches.
    - No behavioral source remains at all.
  - Corpus-wide, six behavioral sources remain.
  - An outcome in the packets supports every one.

  - **What it misses is documented rather than tuned away**
    - A sweep the box answers `200` is invisible to the behavioral rules.
    - That is what the corpus's own real scanner traffic is.
    - Only User-Agent matching catches it.

- **Three fraud detectors had the same error as the scanner.**
  - `VolumeSpike`:
    - started from a *guessed* baseline of 1.0,
    - truncated it to an integer,
    - and froze it on the first alert.
    - So any source's sixth call in a minute was "5× its baseline",
      permanently.
  - `Wangiri` counted `Failed` and `Redirected` dialogs as short calls.
    - A `404` returns in milliseconds.
    - So three wrong numbers to one prefix were call-back fraud.
  - `SequentialScanning` ran over every call.
    - So a contiguous DID block tripped it.
  - **405 fraud alerts became zero** on the same ten captures.

- **`no_media` and `nat_mismatch` could never be true.**
  - Both need the negotiated SDP.
  - Every production caller passed `None`: CLI, MCP, REST and the filter DSL.
  - `--nat-issues` matched nothing on any capture.
  - So an operator checking for NAT problems got a clean result and stopped
    looking.

  - `diagnose_media` now takes a `MediaContext` rather than an `Option`.
  - So a caller can no longer ask for the diagnosis while withholding what it
    needs.
  - The context makes each choice explicit.
  - Advertised addresses are the **union of every exchange**.
    - RTP spans the whole call.
    - Reading only the newest offer reports every hold and re-INVITE as a NAT
      fault.

  - The NAT rule had to be rewritten, not merely wired.
    - Comparing a stream source against one `c=` line would have flagged one
      direction of **every** healthy two-way call.
  - It is now set membership: a source no SDP in the dialog named.
  - It compares addresses only, never ports.
    - NAT and RTP proxies rewrite ports on healthy calls.
  - Verified against `tshark`.
  - That included a negative control on the exact call the naive rule would
    have falsely flagged.

- **`rtp.orphaned` is now a parse error rather than a silent falsehood.**
  - It asked whether a stream belonging to a dialog belongs to no dialog.
  - The two halves exclude each other by construction.
  - It matched nothing on any capture, while `NOT rtp.orphaned` matched
    everything.
  - The `problems` alias carried it as a dead term.
  - Orphaned media is real.
  - It is still reachable through `--report` and the REST API.
  - Both of those model streams rather than dialogs.

- **`--filter` was ignored by every CLI output path, silently, exit 0.**
  - The expression compiled.
  - Then `--report` and `--json-dialogs` rendered the whole store anyway.
  - The filter was only ever consulted per-packet, in the streaming path.
  - `--cores N` never received it at all.
  - On a 2311-dialog capture, **every valid expression returned all 2311
    rows**
  - An operator narrowing to failed calls got the entire capture back, and no
    indication.

  - Now:
    - `state == 'Failed'` selects 10,
    - `state == 'Completed'` selects 1712,
    - and `--cores 4` agrees with the single-threaded path.
  - `--call-report <ID>` is deliberately not narrowed.
    - A lookup by name is not a listing.

- **The alias flags expanded to different expressions than the documentation
  specified.**
  - `--short-calls` was `duration < 10.0` with no state gate.
    - The documented form is `duration < 5.0 AND state == 'Completed'`.
    - It selected **2310 of 2311 dialogs**.
  - `--slow-setup` tested `setup_time`, where the alias says `pdd`.
  - `--problems` used a 2-term expression, against a documented 13-term one.
    - Neither was a superset of the other.
  - The flags now route through the same expansion the documentation
    describes.

### Documented
- **`rtp.*` fields read `0` for a dialog with no media, not "unknown"**
  - A scored stream never goes below `1.0`.
  - So on a signaling-heavy capture, `rtp.mos < 3.5` selects 2292 of 2311
    dialogs: nearly everything.
  - `AND rtp.packets > 0` selects 2.
  - The documented low-MOS recipe now carries that guard.
- **`no_media`, `nat_mismatch` and `rtp.orphaned` can never be true.**
  - Not "absent from your capture". They are structurally unsatisfiable.
  - The first two only become true when the media diagnosis receives the
    negotiated SDP.
  - Every caller passes none: CLI, MCP, REST, and the DSL itself.
  - `rtp.orphaned` asks whether a stream belonging to the dialog belongs to no
    dialog.
  - Documented where the fields are defined, with the working alternatives.
- **`--fail2ban` emitted a line for every SIP request, with no detector in the
  path at all.**
  - The flag exists to hand detections to a tool whose entire job is to ban
    what it is given.
  - It was handing over the trunk.
  - On an ordinary 11-second carrier capture:
    - **4611 lines naming 180 distinct peers**
    - They were the carrier's SBCs, the PBX and the customer phones.
  - A golden test pinned it that way.
    - It expected a `scanner_detected` line for a normal two-party call's
      INVITE, ACK and BYE.

  - Per-message emission is gone from both the plain and `--group-by` paths.
  - Detections still reach the same sink from the detector paths.
  - With a detector armed, the same capture now yields 2397 lines from 14
    sources, instead of 7153 from 180.

  - `--fail2ban` alone now produces nothing, and says so.
  - An empty jail log reads as "nothing attacked me".
  - That is the most dangerous way for a security tool to be silent.

- **Scanner and fraud detection measured their windows in wall-clock time**
  - So a capture replayed from disk had no window at all.
  - Nothing ever expired, and every counter was a lifetime total.
  - Same defect class as the `SweepClock` fix in 0.5.72.
  - A source reported as "6 calls in 60s" had a true busiest minute of **4**.
  - Packet timestamps now drive the windows.
  - On one capture:
    - scanner sources fall from 17 to 14,
    - and detections unsupported by packet time fall from 2 to 0.

- **Wangiri fraud detection counted every call as a short call.**
  - It read the duration at the INVITE.
  - The dialog had just been created from that very message.
  - So every call measured 0 seconds.
  - The per-prefix tally then walked *every* call in the window, rather than
    the short ones.
  - So the prefix it named could be one where nothing short ever happened.
  - The one alert on the sample set claimed 3 short calls to one prefix in
    60s.
    - It came from a source that sent 3 INVITEs and got **no response at all**.
    - No call ended, and none was short.
  - Duration is now measured when a dialog reaches a terminal state.
  - It is keyed by Call-ID, so a `200 OK` to a `BYE` cannot count it twice.

- **The 60-second volume window was 61 seconds**
  - The cause was `<=` on a truncated `as_secs()`.
  - Fixed to a strict comparison.
  - Reported separately from the over-count above, which had a different
    cause.

- **`--kill-scanner` could wedge the entire MCP surface permanently.**
  - The worker published outcomes with a *blocking* send onto a 256-slot
    channel.
  - Nothing in production ever drained that channel.
  - So it stalled on outcome 257 and stopped draining requests.
  - The request queue filled behind it.
  - `send_kill` then blocked forever.
    - It did so on the capture thread.
    - It held the dialog and stream write locks at the time.
    - Every MCP tool needs those locks to read.
  - Reachable in seconds on a live interface.
    - One sample capture produces 7153 detections.

  - Neither direction can make a thread wait now.
  - Outcomes are booked in a tally before being offered.
  - So a dropped stream event is never a dropped outcome.
  - sipnab logs the totals at shutdown.

- **SIP requests with an extension method were dropped from every output.**
  - 11,623 messages across the sample corpus.
  - The parser matched a 14-name list.
  - [RFC 3261 section 7.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.1) makes the ` SIP/2.0` token the discriminator, not the
    method.
  - One capture had 1,215 dialogs holding only a `200 OK` whose request had
    been deleted.

- **`--portrange` discarded a third of the SIP and reported the remainder as
  complete**
  - 31.2% of messages, 37.7% of dialogs on one capture.
  - We rejected widening the default.
    - It trades a silent 32% loss for a silent 15% one, and merely looks fixed.
    - The traffic spans 1,198 distinct service ports.
  - Out-of-range SIP is now counted per service port.
  - It is reported beside the totals it reduced, so the numbers reconcile.
  - Live capture cannot report this.
    - `--portrange` becomes the BPF filter.
    - So the kernel drops the traffic first.

### Security
- The documented fail2ban jail in `docs/examples.md` used `maxretry = 1` and
  `bantime = 86400` with no `ignoreip`.
  - On a real trunk, that is a day-long ban of the carrier on first contact.
  - Rewritten with:
    - `maxretry = 5`,
    - `bantime = 3600`,
    - a commented `ignoreip` for trunk peers,
    - a `fail2ban-regex` dry run,
    - and an offline step that counts who the jail would ban from a capture of
      a normal hour, before anything is enabled.

## [0.5.72] - 2026-08-01

### Security
- **Reading a capture FILE with `--kill-scanner` transmitted real packets to
  third parties.**
  - Offline analysis is supposed to be inert. It was not.
  - The scanner-kill responder fired on packets read from a pcap.
  - It sent SIP responses to the addresses recorded inside it.
  - Those addresses belong to whoever was on the wire when the capture was
    taken.
  - They do not belong to the person analyzing it, or to their network.
  - Verified during development:
    - three responses (317/317/322 bytes) left the machine,
    - for three public addresses on ports 5060/5060/5080,
    - from a capture file.

  - Fixed structurally rather than with a check.
  - `TransmitPermit` (new, `src/security/transmit_guard.rs`) is a zero-size
    token.
  - Its only constructor takes the `CaptureSource`.
    - It returns `Some` for live capture and HEP.
    - It returns `None` for a file.
  - `send_to_v4`, `send_to_v6` and `KillUdpSocket::send_to` all require one.
  - So transmitting from an offline run is a compile error.
  - It is not a runtime condition that a future code path can forget to test.
  - Detection, alerting and reporting still run offline.
  - The run explains that it will not answer, and why.

- **`-O` pointed at the input capture destroyed it and exited 0.**
  - Naming the same path for input and output truncated the file being read.
  - That file is frequently the only copy of the evidence.
  - The run reported success.
  - `ProtectedInputs` (new, `src/capture/output_guard.rs`) compares canonical
    paths.
  - So symlinks, `./` prefixes and glob expansions cannot slip past.
  - It refuses before the first byte is written.
  - It is wired into every route that can name an output file:
    - the CLI plan,
    - startup commands,
    - the MCP root resolver,
    - and the TUI save path.

### Fixed
- **RTCP reception reports overwrote sipnab's own measurements, so the quality
  numbers described someone else's path.**
  - `process_rtcp` wrote the far end's `jitter` and `cumulative_lost` straight
    into the stream.
  - MOS scored those.
  - Two consequences:
    - An unauthenticated packet could move the quality figure.
    - On a mid-path capture, the report describes a *different* segment from
      the one in front of sipnab.

  - Measured against `tshark` ground truth:
    - sipnab's own measurement agreed with tshark on all 533 streams of one
      capture.
    - Its *reported* loss disagreed on 10, every one a false positive.
  - A 1302-packet PCMU stream with zero measured loss was reported at 5.5% loss
    and MOS 2.94.
  - The single worst jitter figure in the corpus, 272,087 ms, came from RTCP.
    - The stream's own measurement was 0.985 ms.
  - The overwrite also erased real loss.
    - A stream with 78 measured lost packets reported 0.
  - Corpus-wide, 553 streams had measurements overwritten.

  - Reports now go to a provenance side-table (`StreamStore::remote_report`).
  - They never reach the score.
  - A remote assertion is no longer reachable through `RtpStream` at all.
  - Reports attach to every stream carrying the SSRC, rather than an arbitrary
    first match.
  - MOS values will move: 104 of 542 streams changed in one capture alone.

- **RTCP XR on an odd port was parsed as RTP and invented streams.**
  - The separate-port branch of `is_rtcp_packet` accepted only types 200–204.
  - So an XR (207) went to the RTP path.
  - There the first report-block header read as an SSRC.
  - Corpus-wide:
    - 374 RTCP datagrams misrouted,
    - producing 28 phantom streams,
    - all payload type 79.
  - The branch now accepts the whole RFC 5761 range.

- **Jitter was quantised to whole milliseconds, which is larger than the signal
  being measured.**
  - The interarrival delta used `num_milliseconds()`.
  - On a 20 ms stream the variation is itself sub-millisecond.
  - So truncation discarded it and inflated the result.
  - Against tshark over 529 streams:
    - Streams reported above tshark's *maximum* jitter fell from 319 to 6.
    - Streams inside tshark's [min,max] band rose from 210 to 522.
    - The median ratio to tshark's mean went from 2.73× to 1.10×.
    - The worst case went from 39.5× to 3.0×.

- **Static payload types assumed an 8 kHz clock.**
  - `clock_rate_from_pt` knew 8 of RFC 3551's 24 assigned types.
  - It defaulted the rest to 8000.
  - So these were off by up to 11.25×:
    - JPEG, H.261, MPV, MP2T and MPA (all 90 kHz),
    - plus L16 and DVI4.
  - One corpus stream measured 88,336,408 ms of jitter.
  - sipnab applies the full RFC 3551 Tables 4/5 mapping at stream creation,
    before the first jitter sample.
  - A stream whose clock is still a guess now reports its jitter as unknown,
    rather than publishing a number.
  - Late SDP that corrects the clock restarts the estimate.
  - It does not rescale history, which it cannot rescale.

- **Registration diagnosis said "the endpoint is offline" for every rejection
  code.**
  - It said so for `403` in dialogs where the endpoint had already answered a
    `401` challenge.
    - That endpoint had demonstrably transmitted and been answered.
  - It said so for `480 No DNS results`.
    - There the reason phrase contradicts it outright.
  - Corpus-wide, the sentence fired 46 times across codes 403, 404, 480 and
    483.
  - It was wrong every time.

  - Each code now maps to one RFC 3261 clause:
    - A challenged `403` points at the credentials offered.
    - An unchallenged `403` says only that the registrar refused.
    - `404` is an unknown address-of-record.
    - `423` reports the expiry negotiation.
    - `408` says "consistent with" a reachability problem, rather than
      asserting one.
    - Anything the code does not determine reads back the reason phrase, and
      stops.
  - The two surfaces that printed this had hand-copied the prose.
  - So both said the same wrong thing.
  - They now render one shared string.
  - A test pins it character-for-character.

- **Idle compaction evicted the final status code, so completed calls reported
  no outcome.**
  - A 25-message `INVITE` that completed with `200` returned `None` from
    `final_status_code()` after compaction.
  - The report's Code column showed `-`.
  - "no final response" is a fault sipnab diagnoses in its own right.
  - So the loss read as a specific failure that never happened.

  - `compact_idle` now keeps the messages that carry meaning, wherever they
    sit:
    - the opening request,
    - `BYE`/`CANCEL`,
    - and every final response plus `401`/`407`.
  - It de-duplicates them by `(status, CSeq method)`.
    - So a `200` sent eight times pins one message.
  - The remaining budget goes to the most recent messages.
  - So the middle is what compacts.
  - The message cap is unchanged.

- **Offline analysis was not deterministic — the same capture gave different
  answers on different machines.**
  - `compact_idle` and `mark_orphaned` compared `Utc::now()` against PACKET
    timestamps.
  - A wall-clock `Instant` gated the sweep itself.
  - Offline, those have no relationship.
  - A 2016 capture is always "idle".
  - So what survived depended on how many 5-second sweeps fitted into the run.

  - Measured on a 4.5M-packet set:
    - The release build kept 84,882 messages and a 44-rung flow ladder.
    - The debug build over the same bytes kept 84,568 and 24 rungs.
    - That is 314 messages gone, and 1,410 differing report lines.
  - Two engineers reading one capture saw different ladders.

  - A `SweepClock` now drives both the gate and the sweep's `now`.
    - When reading files, it uses the timestamp of the most recent packet.
    - For live capture it keeps wall time, where that is correct.
  - It is monotonic. So a reordered packet cannot rewind the schedule.
  - After: byte-identical, zero differing lines.

  - The speed-dependence test uses `--replay` as its slow arm, rather than a
    test hook.
  - It cannot flake in the failing direction.
    - After the fix, the report is a pure function of the fixture bytes.
    - So a loaded CI machine makes the two arms agree rather than disagree.

- **Input resolution dropped files silently, seven ways.**
  - Symlinked captures vanished.
    - `follow_links(false)` makes `is_file()` false for the link itself.
  - walkdir and glob errors were discarded by `filter_map(Result::ok)`.
  - The dedup keyed on the canonical path, while the explicit-file upgrade
    compared raw paths.
  - `--input-name` was read in one place, and so did nothing for globs.
  - A glob matching a directory was dropped.
  - `warn_on_overlap` had never fired.
    - It applied an absolute `f64::EPSILON` to epoch seconds of magnitude
      1.5e9.
    - That degenerates to exact bit equality.
    - It also compared starts rather than ranges.

  - The run summary reported `paths.len()`.
  - That is the size of the set decided before any file was opened.
  - So a run that opened 3 of 27 files still claimed 27.
  - It now reports what actually happened: *"Read 4532272 packets: 14 of 15
    file(s) read in full, 1 stopped early"*.

- **MCP query tools truncated silently.**
  - `list_dialogs` returned 50 of 2311 dialogs as a bare array.
  - It had no total, no flag and no cursor.
  - The remainder was unreachable, not merely unshown.
  - It matters more here than elsewhere, because the consumer is an LLM.
  - An agent asked "how many calls failed?" counts the rows it received, and
    answers confidently.

  - `list_dialogs` and `find_problems` now return `{dialogs, returned,
    total_matched, truncated, next_cursor}`.
  - That matches `search_by_time`, which already did this.
  - Paging reaches all 2311 in 3 pages.
  - The cursor is `tail_dialogs`' compound form, via one shared parser.
  - But it is keyed on `created_at` rather than `updated_at`.
    - A full listing must not follow records as they move.
    - Otherwise a dialog gaining a message mid-sweep jumps past a cursor
      already gone by, and vanishes.

  - `find_problems` and `search_by_time` gained `filter`.
  - `rtp_stats` gained a capture-wide mode.
    - It reaches streams no `call_id` can.
    - `codec-negotiation.pcap` has four streams and zero dialogs.
    - Orphans are what NAT and one-way faults look like from the media side.

  - A MOS bound **excludes ungrounded streams and reports how many**.
  - Silent filtering fails both directions:
    - A healthy AMR-WB stream never appears under `max_mos`.
    - A degraded one gets selected on a placeholder.
  - On one file, `max_mos: 4.3` returns 36 matched and 18 excluded.
  - Every one of the 18 scores the identical 4.216 placeholder.

- **`--strip-secrets` sanitised only the first `-I` and exited 0.**
  - Given two pcapng inputs, it stripped one.
  - It left the other's `CLIENT_RANDOM` intact, and reported success.
  - It now resolves the full set.
  - It refuses anything but a single capture, naming every file.
  - A privacy control doing a fraction of its job silently is the failure being
    fixed.
  - `-I <dir>` naming exactly one capture now works.
    - It previously died with `Is a directory`.

- A shipped rpm had no documented install command.
  - Four variants publish.
  - `docs/install.md` documented three.

### Added
- `docs/design/large-capture-memory.md` — what happens when a capture's
  retained data exceeds memory.
  - sipnab does not run out. It silently analyses less.
  - It includes:
    - a measured memory model,
    - the caps that are parsed and never read,
    - and eviction that discards the oldest dialogs uncounted.
- `docs/design/deferred-and-declined.md` — four long-open design questions
  resolved, each with what would reopen it.
  - A declined feature with a recorded reason is finished work.
  - An undecided one comes back forever.


### Fixed
- **`[limits]` config keys were parsed, validated, documented — and never
  read.**
  - A config saying `dialog_limit = 100` loaded cleanly and printed no warning.
  - It still returned 18948 dialogs.
  - `max_streams`, `max_reassembly` and `hep_rate_limit` were dead the same
    way.

  - That is worse than an absent key.
  - `config.rs` *validates* them, rejecting 0 with a helpful message.
  - So sipnab confirms the setting loaded, and the operator believes the cap is
    real.
  - Someone capping dialogs on a shared host to be a good tenant had no cap at
    all.

  - The cause was in the flags, not the config.
  - Each had a clap `default_value`.
  - So the field was filled whether or not the operator passed anything.
  - "Not given" and "given the default" were indistinguishable.
  - That left the config key nothing to override.
  - The four flags are now `Option`.
  - The defaults moved to `Cli::DEFAULT_*`.
  - Resolvers establish the precedence:
    - explicit flag,
    - then `[limits]`,
    - then the default.
  - `--portrange` already worked this way, and its comment says why.
  - The caps now match it.

  - Gated by `every_documented_limits_key_changes_observable_behaviour`.
    - It runs the binary with and without each key, over a fixture that
      exceeds it.
    - It fails if the output is identical.
  - Parsing tests passed throughout.
  - They always would. That is exactly how four keys shipped dead.

- **`--cores` lost about half the messages of proxied calls.**
  - Verified on a single file: 1173 of 2311 dialogs reported a different
    `msg_count` under `--cores 4` than single-threaded.
    - 4 against 2, 8 against 4.
  - The dialog *set* matched exactly.
  - So anything checking Call-IDs saw nothing wrong.

  - `parallel.rs` shards by host pair.
  - Its module doc asserted that a call's SIP between two hosts stays together.
  - That is false through a proxy.
    - The messages shard to different workers.
    - `merge` kept whichever fragment had more messages, instead of combining
      them.
  - Now 0 of 2311 differ.

- **`merge` bypassed the dialog capacity cap**
  - So `--cores N` permitted up to N times the configured limit.
  - That is the setting an operator uses to bound memory, silently multiplied
    by the core count.

- **Dialog eviction was uncounted on the path actually taken.**
  - `capacity_dialogs_dropped` was incremented only in the `--no-rotate`
    branch.
  - On the default drop-oldest path, nothing counted at all.


### Fixed
- **`--cores N` ignored multi-file input entirely.**
  - `-I <dir> --cores 4` returned **0 dialogs**.
  - The single-threaded path returned 18948.
  - `run_cores_file` reached for `cli.primary_input()`.
    - That is the first `-I` *argument*, not a resolved file.
  - It handed that raw string to the pcap opener.
  - So a directory, a glob, or a repeated `-I` all collapsed to one
    unopenable path.
  - `main.rs` dispatched this mode before `bootstrap::launch`.
  - That discarded the resolved, timestamp-ordered list the plan already held.

  - The genuinely silent form was repeated `-I a -I b`.
    - It read only `a`.
    - It reported 2 dialogs instead of 3.
    - It exited 0.
  - (The directory form did print "Is a directory" and exit 1.
    - My own reproduction hid that behind `2>/dev/null`.
    - That is worth recording as a reminder: a discarded stderr turns a loud
      failure into a silent one.)

  - `run_offline_parallel_file` now takes the resolved path set.
  - It reads it through one worker pool.
  - So cross-file dialog stitching survives.
    - Both halves of a split call route to the same worker by host pair.
    - They land in the same store, matching `capture_files`.
  - Error policy now matches too:
    - The first file's open failure is fatal.
    - Later files are skipped with a log.
    - A mid-file read error stops that file only.

  - That last part mattered more than expected.
  - `--cores` previously turned a truncated file into exit 1 with **no report
    at all**.
  - So it discarded the analysis of every `tcpdump -C -W` ring buffer it was
    pointed at.
  - A truncated final member is the normal state of a ring buffer.

  - Tests compare dialog *fingerprints* (`call_id state msg_count`), not
    Call-ID sets.
    - `merge` is Call-ID-keyed.
    - So cross-worker fragments union back into one entry.
    - An ID-only assertion passes while the reconstruction is wrong.
  - Mutation-tested four ways, including:
    - restoring the original bug,
    - and rotating the shard per file.


## [0.5.71] - 2026-07-31

### Fixed
- **The analyze page refused real capture filenames.**
  - `sipnab.com/analyze/` gated on a suffix allowlist (`.pcap`, `.pcapng`,
    `.cap`).
  - That is wrong in both directions on files that come out of actual capture
    tooling:
    - `tcpdump -C -W` writes `tg.pcap0` .. `tg.pcap9`. So every member of a
      ring buffer was turned away.
    - Captures with no extension were turned away too.
    - One file named `.pcap` in a real directory is pcapng inside. The check
      accepted it under the wrong label.
    - Any junk renamed to `.pcap` passed.

  - The page now identifies a capture by its leading bytes:
    - the four libpcap magic variants,
    - the pcapng Section Header Block,
    - and gzip.
  - The OS file picker no longer filters by suffix either.
    - That greyed out exactly the files people were trying to open.
  - Verified against a real directory:
    - 27 captures accepted,
    - 15 non-captures (`.sh`, `.log`, `-stamp`) rejected,
    - matching the CLI's own resolution file for file.

  - **This is not a weakening of security.**
    - The analyze page is client-side WASM.
    - The file never leaves the browser. So there is no server to attack.
    - Renaming defeats a filename check. It never was a control.
  - The real boundaries are unchanged:
    - the WASM sandbox,
    - the parser's own validation,
    - and the existing ~250 MB size cap.
  - Rejecting by content is strictly more accurate than rejecting by name.


### Fixed
- **A truncated capture file aborted the whole set, and truncation is the
  normal state of a ring buffer.**
  - Shipped in 0.5.70 with multi-file input.
  - `capture_files` propagated a libpcap read error with `?`.
  - That abandoned every remaining file.

  - Found by pointing `--recursive` at a directory whose oldest member was a
    partial capture.
  - That file sorts **first**.
  - So the run stopped at file 1 of 27.
  - It reported **1 dialog instead of 19358**.
  - Meanwhile it exited 0 and printed a summary.
  - The only visible sign was a single `WARN` line.

  - It nearly escaped notice twice:
    - In the first directory, the truncated member happened to sort *last*.
      So 15 files started and 14 finished, with nothing lost.
    - The test written to catch it passed against the unfixed code twice.
      - Once because the fixture was cut at a record boundary, which libpcap
        reads happily.
      - Once because it asserted on the file read *before* the break.
  - A read error now stops that file, and the set continues.
  - That matches how open failures were already handled.

  - `tcpdump` leaves the newest ring-buffer member short whenever a capture is
    still running.
  - So this is the common case, not a corrupt-file edge case.

## [0.5.70] - 2026-07-31

### Fixed
- **DNS traffic was reported as RTP streams.**
  - Found by running the new multi-file input over 921 MB of real traffic.
  - It showed four one-packet "streams" with SSRC `0x00000000` between a host
    and `1.1.1.1:53`, out of 1217 streams total.

  - `is_rtp_packet` inspects the payload only:
    - 12+ bytes,
    - version bits `10`,
    - payload type outside the RTCP range.
  - That accepts roughly a quarter of arbitrary bytes on the version check
    alone.
  - A DNS transaction ID supplies the pattern.
  - The strict heuristic would have rejected every one:
    - even destination port,
    - three consecutive packets agreeing on SSRC, payload type and sequence.
  - But it never ran. The payload-only branch returns first.

  - Below port 1024, that heuristic now has to corroborate the payload.
  - The payload is no longer taken on its own word.
  - Real media is untouched.
    - [RFC 3550 section 11](https://www.rfc-editor.org/rfc/rfc3550.html#section-11)
      places RTP in the dynamic range.
    - Nothing legitimately carries it on a system port.
  - Re-run on the same corpus:
    - 1213 streams,
    - the four phantoms gone,
    - every real stream and all 18241 dialogs unchanged.

  - A phantom stream is not harmless.
  - It is one more row an operator reads past during an outage.
  - It is attached to an endpoint that never carried media.

### Added
- **`-I` reads a directory, a glob, or several files — and reads them in the
  order the packets were captured.**
  - It took a single path.
    - A directory errored "Is a directory".
    - A glob errored "No such file or directory". The shell does not expand a
      quoted one. Over SSH or in an MCP config there is no shell.
    - A second `-I` errored "cannot be used multiple times".

  - **The ordering is the part that matters.**
    - `tcpdump -C 100 -W 10` writes a ring buffer and then *wraps*.
    - It overwrites the oldest file in place.
    - A real 10-file set measured for this ran in this time order:
      `tg.pcap7`, `tg.pcap8`, `tg.pcap9`, then `tg.pcap0` through `tg.pcap6`.
    - The numeric suffix records where tcpdump was in its cycle, not when the
      packets arrived.
    - Neither lexicographic nor natural-numeric filename order reconstructs it.
    - So sipnab sorts by each file's **first packet timestamp**.
  - Every timing derivation assumes monotonic timestamps:
    - post-dial delay,
    - setup time,
    - retransmission detection,
    - and the RFC 3261 Timer B/C/H bounds in the signaling diagnosis.

  - **What it buys:**
    - The files feed one dialog store.
    - So a call whose INVITE lands in one file and whose BYE lands in the next
      is reconstructed, instead of fragmented.
    - On that 921 MB set:
      - reading the files individually reported 20512 dialogs,
      - and reading them together reported 18241.
    - **2271 calls, 11% of the capture, crossed a boundary.**
    - Read one at a time, each of those appears as a call that never ends plus
      a stray BYE.
    - Neither half is the truth.

  - sipnab recognizes a file as a capture by **opening it**, not by its
    extension.
    - `tg.pcap0` has the extension `pcap0`.
    - `SIP_CALL_RTP_G711` has none.
  - The first packet must be read anyway to order the set.
  - So the open doubles as the test, and accepts exactly what libpcap accepts.
  - gzip members are decompressed transparently.
  - So a directory mixing `.pcap` and `.pcap.gz` needs nothing special.

  - A file named directly with `-I` that cannot be read is an error.
  - A file *discovered* by expanding a directory or glob is skipped with a
    warning.
    - Directories hold README files and partial captures.
    - This repository's own sample directory holds a NetMon capture libpcap
      cannot open.

  - `--recursive` descends into subdirectories. It is off by default.
    - Recursing silently can analyze several times the traffic you pointed at.
    - Nothing in the output would say so.
  - `--input-name` filters by filename glob at every depth.

  - Packet count, duration and the replay timeline are shared across the set.
  - So `--count 100` over four files means a hundred packets, not four
    hundred.

  - Single-file behavior is unchanged.
  - A test asserts the long-standing 2-dialog result for the G.711 fixture, to
    keep it that way.
  - One behavior did change.
    - `-I` now validates during planning.
    - So a mistyped path fails before any thread starts, rather than inside the
      capture reader.


### Added
- **The MCP walkthrough now teaches the tools, not just the wiring.**
  - Every deployment scenario was documented in detail.
  - The page stopped at *connected*.
  - A reader finished it knowing how to reach sipnab from a laptop, and nothing
    about what to ask it.
  - Twenty-four tools, zero worked examples.

  - "Diagnose a real problem with the tools" adds six task-first recipes.
  - Each is a question an operator actually arrives with:
    - why one call failed,
    - whether codecs caused a 488,
    - why a phone will not register,
    - why audio was bad on a call that connected,
    - what you are connected to,
    - and how to save a live capture before stopping it.
  - A flowchart puts `triage_call` first.
    - Its signaling/media verdict decides which half of the stack to search.
    - Getting it wrong costs an hour.

  - **Every output block was produced by running the tool against a capture in
    `tests/pcap-samples/`**
    - They were not written to look plausible.
  - Gathering them is how the two codec bugs below were found.

- **The AMR-WB impairment values, from the ITU-T tables that publish them.**
  - Follow-up to the MOS placeholder below.
  - That entry left open what the number *should* be for cellular codecs.
  - `src/rtp/emodel_wb.rs` implements the wideband E-model:
    - ITU-T G.107.1 (06/2019) as amended by **Corrigendum 1 (01/2020)**,
    - with the `Ie,WB` values from G.113 (09/2024) Tables IV.1 (monotic, nine
      modes) and IV.3 (diotic, six),
    - and the `Bpl,wb` loss factors from Table IV.4.

  - Deliberately a separate model, rather than new rows in `estimate_mos`.
    - Those are wideband values anchored at `Ro,WB = 129`.
    - `estimate_mos` is narrowband G.107, anchored at 93.2.
    - Mixing them is a 35.8-point scale error, not an approximation.
  - A `MOS_CQEW` and a `MOS_CQE` must not be averaged, or held to one
    threshold.
  - So the scale is reported with the number.

  - Every function returns `Option`.
  - It returns `None` wherever nothing is published, which is more often than
    expected:
    - **AMR narrowband has no published value at all.**
      - G.113 has no AMR-NB row.
      - GSM-EFR (12.2 kbit/s, `Ie = 5`) and TIA IS-641 (7.4 kbit/s,
        `Ie = 10`) are close relatives at coincident bitrates.
      - They are **not** substituted.
    - **EVS is published on the fullband scale only**, SWB mode, diotic.
      - There is no EVS `Ie,WB`.
      - G.113's `Ie,fb ≈ Σ Ie,wb + 19` bridge is one-directional.
    - **AMR-WB under loss on a handset is not computable**
      - `Bpl,wb` exists for three modes, diotic only.
      - Borrowing the diotic figure would mix listening contexts inside one
        equation.
    - Three modes have no diotic value, and are not interpolated.

  - Scoring also needs the **mode**, which the codec name does not carry.
  - The nine modes span `Ie,WB` 1 to 41, about 4.49 down to 3.51 MOS.
  - `amr_wb_kbps_from_fmtp` pins it from an SDP `mode-set` naming exactly one
    mode ([RFC 4867 section 8.1](https://www.rfc-editor.org/rfc/rfc4867.html#section-8.1)).
  - A multi-mode set says what the stream may do, not what it did.

  - Two published oddities are preserved rather than smoothed:
    - 23.85 kbit/s scores *worse* than the slower 23.05 (`Ie,WB` 8 against 1).
      That inversion recurs across three tables.
    - Listening context is worth up to 15 R-points. So it is a required input
      with no default.

  - New reference page [MOS and codecs](docs/mos-and-codecs.md).
  - `the_published_amr_wb_tables_match_the_model` gates its tables against the
    model.
    - It was added because five of the fifteen MOS figures were hand-computed
      and rounded wrong on the first pass.
    - That error was small enough to read as plausible.

  - Sourced by three independent extractions of the ITU-T PDFs.
  - An adjudicating pass then re-fetched every document.
    - It read the equation pages as rendered images.
    - The text layer had dropped the Symbol-font operators.
  - That pass caught six disagreements.
  - Two of them would have shipped wrong on a majority vote:
    - Eq (7-13)'s `25 × 1.29` delay factor (understating delay impairment by
      22.5%),
    - and Eq (7-9)'s `K = 0.08·T + 10`.

### Fixed
- **`rtp_stats` reported `mos_grounded` beside no MOS at all.**
  - The grounding flag was added to the tool that publishes stream quality.
  - But that tool builds on the NDJSON stream shape, which carries no `mos`
    field.
  - MOS lives on the dialog there.
  - So the flag described a number absent from the payload.
  - That is worse than saying nothing. It implies a MOS is present.
  - `rtp_stats` now carries the score itself.
  - The test asserts a real value in the G.107 range, rather than merely that
    the flag exists.

- **`check_codec_negotiation` reported `no_common_codec` for a call that
  connected.**
  - `SIP_CALL_RTP_G711` offers `PCMA`/`PCMU` and answers `pcma`/`pcmu`.
    - Each vendor uses its own spelling.
  - The comparison was an exact string match.
  - So a call that answered **200 OK** and carried real G.711 audio was
    reported as a codec mismatch.
  - [RFC 4855 section 1](https://www.rfc-editor.org/rfc/rfc4855.html#section-1) makes the encoding name case-insensitive.
  - The comparison now folds case.
  - `offered` and `answered` keep each side's wire spelling, which is the
    evidence.

  - Not an error, but a confident wrong answer, which is worse.
  - Mid-outage, it sends an operator to reconfigure a codec list that was
    already working.

- **Codecs went unnamed whenever SDP carried no `a=rtpmap`.**
  - Codec names were read only from `a=rtpmap`.
  - But RFC 3551 assigns payload types 0-34 permanently.
  - An rtpmap is required only for the dynamic range (96-127).
  - A plain `m=audio 8000 RTP/AVP 0 8` yielded an empty codec list.
    - That is what most SBCs and hardware phones send for G.711.
    - It reaches an operator as "the far end offered nothing".
  - `static_payload_name` supplies the RFC 3551 Table 4/5 names.
  - An explicit rtpmap still wins.
  - Dynamic types with no rtpmap stay unnamed, rather than guessed at.
  - Codec order now follows the `m=` line.
    - That is the offerer's stated preference.

- **A link-checker exclusion for LinkedIn.**
  - It answers non-browser user agents with HTTP 999.
  - It rejects `HEAD` with 405, even from a browser UA.
  - It serves the page normally to a browser `GET`.
  - We verified all three ways.
  - The link is in the site footer.
  - So one denial failed every built page at once.

- **MOS was a guess wearing the shape of a measurement for every codec except
  three.**
  - `estimate_mos` has a `_ => 5.0` arm, commented "Unknown codec, moderate
    impairment".
  - So AMR, AMR-WB, EVS and G.722 all score **4.216** at 10 ms jitter.
  - That is byte-identical to a stream whose codec was never identified.
  - Verified by calling the function directly.

  - For AMR-WB that is wrong by roughly a full MOS point in either direction.
  - Its nine modes genuinely span about 4.49 down to 3.51.
  - The number reached all of these, with no caveat anywhere:
    - JSON,
    - REST,
    - MCP,
    - both TUI views,
    - Prometheus,
    - the filter DSL's `rtp.mos`,
    - and the WASM exports.

  - `estimate_mos` still returns a number.
    - An abrupt `Option` would break the REST schema, `rtp.mos`, the Prometheus
      series and the WASM exports at once.
  - But the confidence is now published beside it.
  - `mos_grounding()` reports `Published` or `Unpublished`.
  - The `rtp_stats` MCP tool carries `mos_grounded`, plus a note when false.
    - An agent reading a bare `mos: 4.2` will reason about it either way.

  - A test asserts the two cannot disagree.
    - A codec claiming `Published` must not score the same as an unidentified
      stream.
  - Mutation-tested by marking AMR-WB grounded, which fails.

  - Found by an adversarially-verified spec review.
  - **The deeper question — what the number should BE for cellular codecs — is
    unresolved and needs a decision**
    - ITU-T G.113 publishes wideband values for AMR-WB on a different R-scale.
    - But it has no AMR-NB row at all.
    - It covers EVS only in SWB mode.

### Fixed
- **`--alert syslog` did nothing.**
  - The flag is declared *"Alert channels (repeatable: syslog, json, exec)"*.
  - Every documented example passes a channel name.
  - But the value went to `AlertRule::parse`.
  - Its grammar is `<name>:<threshold>/<window>`.
  - So `--alert syslog` warned *"Skipping invalid alert rule"* and enabled
    nothing.
  - Meanwhile `docs/examples.md` told the reader it was writing to `LOCAL0`.

  - For a security path, this is the worst available shape.
    - Not a crash, and not a wrong answer.
    - An operator who believes alerting is on.
    - Nothing fires, and nothing says so.
  - It affected:
    - `README.md`,
    - three cookbook recipes,
    - two CLI reference examples,
    - and the website mirrors.

  - A bare word is now a channel, as advertised.
  - A value containing `:` is still parsed as a rule.
    - So anyone who found the old grammar in the source keeps working.
  - An unrecognised word draws a warning naming the valid channels, instead of
    vanishing.

  - Found by the synthesis step of an adversarial spec review.
  - None of the five specs that reviewed this area caught it.
  - It surfaced from reading the flag's declaration against its consumer.

### Fixed
- **MCP tool documentation was thinner than the table suggested.**
  - Five tools had a row in the tool table and no section of their own:
    - `triage_call`,
    - `search_by_time`,
    - `list_captures`,
    - `export_capture`,
    - `export_audio`.
  - Ten more, all predating this release, had a section and a parameter table,
    but no worked example.

  - The cause was the gate.
  - `mcp_tool_table_lists_every_registered_tool` checks the **index**.
  - An index is not documentation.
  - It was green throughout. So nothing signaled the gap.

  - Every one of the 24 tools now has its own heading and a real captured
    example.
  - `every_mcp_tool_has_a_documented_section_with_an_example` attributes each
    example to the heading it sits under.
    - So a fenced block elsewhere on the page cannot satisfy it.
  - It is mutation-tested both ways.
    - Removing a section fails it.
    - Removing an example fails it.

### Fixed
- **The MCP diagnostic tests raced the pcap reader and passed on Linux by
  luck.**
  - They sent a tool call as soon as the server initialized.
  - That was before sipnab had finished reading the capture into the store.
  - Linux won that race every time.
  - macOS did not. It reported exactly what an empty store looks like:
    - "nothing to export: no messages are held",
    - "call_id not found",
    - and a search window covering everything matching nothing.

  - A test that wins a race on one platform is an unobserved failure, not a
    pass.
  - The helper now polls `capture_status` until the file source reports
    exhausted.
    - That is what that tool exists to answer.
  - Both call paths share one implementation.
    - They were separate.
    - Fixing only one would have let the same race back in through the other
      door.
  - Verified over eight consecutive runs.
  - Also verified once under synthetic CPU load, to widen the window.

### Added
- **`docs/sip-parameters.md` — the IANA SIP parameter registries.**
  - 35 URI parameters, 201 header-field parameters and 36 option tags.
  - Each comes with the RFC that defines it.
  - Built from IANA directly, the way `sip-response-codes.md` and
    `sip-methods.md` were.
  - Option tags get a note.
    - A `420 Bad Extension` is usually one end requiring a tag the other does
      not support.

  - The "sipnab parses" column claims **three** parameters: `branch`, `tag`,
    `expires`.
  - It says why it is conservative.
  - An earlier draft computed it by grepping the source for each name.
    - It reported 41 of 204.
    - That was wrong and flattering.
    - `m`, `code`, `alg` and `count` all appear in unrelated code.
    - A substring match is not evidence of parsing.
  - The column now names only what traces to a real extraction site.

  - The page is explicit that unparsed does **not** mean discarded.
  - sipnab keeps the full header.
  - So every parameter here is visible in `get_message`, the TUI detail pane
    and any export.

  - `sip_parameter_claims_match_the_parser` does three things:
    - ties each claim to the accessor justifying it,
    - keeps the note that stops the grep being reinstated,
    - and floors the registry sizes, so a failed fetch cannot ship a short
      table.

### Added
- **The remaining MCP tools: `list_captures`, `export_capture`, `export_audio`
  and `shutdown_server`.**
  - 20 → 24 tools.

  - All three file tools are confined to `--mcp-file-root`.
  - They take a **bare filename, never a path**.
  - That is the whole security model, and it is deliberate.
    - `export_capture(path="/etc/cron.d/x")` is a remote code execution
      primitive, not an export.
  - They refuse anything with a separator, a `..`, or a root prefix, before
    any filesystem call.
  - Without the flag, the tools refuse to run rather than guessing a
    directory.

  - `shutdown_server` needs `--mcp-allow-shutdown` (off by default).
  - It dry-runs unless told otherwise.
  - It refuses to discard an unsaved live capture, unless the caller names the
    discard.
  - It requests the same graceful stop SIGTERM does, rather than inventing a
    second path.

### Fixed
- **The path-traversal test passed against a deliberately broken validator.**
  - It asserted only that an error came back.
  - `/etc/passwd` and `sub/dir.pcap` *did* error, from the filesystem.
  - But that was after the code had already accepted them and attempted the
    write.
  - On a root-running server, the same input would have succeeded.
  - The test now asserts the refusal came from validation.
  - Mutation-testing confirms it.
    - The weakened validator's error is
      `writing /etc/passwd: Failed to create output file`.
    - That is the code trying, not refusing.

### Added
- **Seven MCP tools, three of them shaped by how VoIP is actually diagnosed.**

  - Research on SIP troubleshooting gives one steer above all others: *almost
    every issue that stops a call connecting is a SIP problem, while one-way
    audio and quality are RTP problems*.
  - That split is the **first** triage decision, and no tool made it.
  - So an agent had to infer it from a pile of fields.

  - **`triage_call`** — signaling, media, both, or none, with the evidence for
    each.
    - Start here.
    - The two halves have different causes and different fixes.
  - **`check_codec_negotiation`** — codecs offered against codecs answered,
    for 488 Not Acceptable Here.
    - That response usually means the far end
 was offered nothing it accepts.
  - **`diagnose_registration`** — registered, rejected, looping on auth, or
    granted a short expiry.
    - "Is this phone online?" is a different question from "why did this call
      fail?".

  - Plus four from the roadmap:
    - `explain_response_code` (the IANA registry rather than an agent's
      memory),
    - `compare_dialogs` (two calls, with the differences named),
    - `get_sdp_timeline` (codec negotiation over the life of a call),
    - and `search_by_time`.

### Fixed
- **`check_codec_negotiation` conflated "no SDP" with "no answer".**
  - A call can legitimately carry no SDP.
    - Examples: hold with inactive media, or a reject before any offer.
  - Reporting `no_answer` for it sends an operator hunting a reply that was
    never expected.
  - During an outage, that is time spent on a question the capture cannot
    answer.
  - Now there are four outcomes.
  - `sdp_exchange_count` lets the reader tell absent SDP from SDP carrying no
    codecs.

  - Found by checking a demonstration instead of trusting it.
  - The tool returned empty lists on `sip-488-codec-reject.pcapng`.
  - That was *correct*. That capture has no `m=audio` line at all.
  - But it was identical to what a broken extractor produces.
  - `mcp_diagnostic_tools_test` now runs the real binary over real captures.
  - It asserts specific expected values, verified from the packets.
  - A plausible-looking result is not evidence.

### Changed
- **Documented what omitting `-d` actually does, which is
  platform-dependent.**
  - The CLI reference said "auto-detects the default interface".
  - That reads as *one* interface everywhere.
  - It is wrong on Linux, in the direction that matters.
  - With no `-d`, no `-I` and no `-L`:

  | Platform | Default | Scope |
  |---|---|---|
  | Linux | the `any` pseudo-device | **every interface at once**, loopback included |
  | macOS / BSD | libpcap's default from the routing table, else the first non-loopback | **one interface** |

  - Both directions of the old wording misinform:
    - A Linux reader concludes they are missing loopback traffic, when they are
      already capturing it.
    - A macOS reader assumes the Linux behavior.
      - They see nothing when SIP is not on the interface libpcap happened to
        pick.
      - That capture looks merely quiet.

  - Corrected in `-d`'s CLI help and both CLI reference trees.
  - Promiscuous mode's non-application to `any` is noted where it belongs.
  - `device_default_is_documented_per_platform` holds the wording.
  - It is mutation-tested against the phrasing it replaced.

  - `capture_status` now names the resolved default too: `"any (all
    interfaces)"`.
  - When first added, it reported `"auto"`.
  - That told an agent nothing about whether one interface or all of them were
    in scope.

### Added
- **`capture_status` and `server_capabilities` MCP tools.**
  - Tier 1 of `docs/design/mcp-tool-roadmap.md`.
  - That roadmap came out of "how do I shut down the remote sipnab?".
  - It found that an agent could not answer a more basic question first.

  - Every one of the previous eleven tools queried *what was captured*.
  - None said **what the server is attached to**.
  - An agent could not tell:
    - a live interface from a file replay,
    - how long it had run,
    - or whether stopping would lose anything.
  - That is precisely why it could not reason about stopping.
  - That gap is worth closing on its own.
  - It is also the prerequisite for a safe shutdown tool.

  - `capture_status` reports source, name, uptime, counts, exhaustion, and
    `unsaved`.
    - That field is true only
 for a live capture with no output file.
    - Its packets are held in memory and nowhere else.
  - With no capture context attached, it reports `"unknown"` rather than
    guessing.
    - Agents consult this field before destroying something.
    - There, a wrong `"live"` is worse than an admission of ignorance.

  - `server_capabilities` reports the version and compiled-in features.
  - It reads them from `cfg!`, so it cannot claim a feature the binary lacks.
  - An agent asking for decryption on a build without `tls` previously got a
    confusing failure, rather than a clear one.

  - Both are read-only.
  - That preserves the invariant that no MCP tool mutates a store.

### Fixed
- **Passing both `-I` and `-d` silently read the file.**
  - They parse together, and `-I` wins.
  - sipnab reads the capture and never opens the interface.
  - The output is byte-identical to a correct run.
  - No warning, no error, no indication anything was ignored.
  - Someone adapting a documented pcap command to watch live traffic naturally
    adds `-d` and leaves `-I` in place.
  - An agent then answers questions about a stale capture with total
    confidence.
  - For a diagnostic tool, a confident wrong answer is worse than a crash.
    Nobody has cause to doubt it.
  - sipnab now warns on stderr.
  - The warning names both flags and says which one to remove.
  - A warning rather than an error.
    - The precedence is long-standing.
    - Someone may rely on it.

### Changed
- **Live capture is now a first-class step in the MCP walkthrough**, not a
  footnote after the pcap recipe.
  - Reported by a user who had the SSH setup working against a file.
  - They could not tell whether `-I` was still required for real-time capture.
  - The section now:
    - shows the `-I` / `-d` choice as a table,
    - gives the live command in full,
    - and warns about passing both.

### Changed
- **How-to headings now name the reader's goal, not the mechanism.**
  - Someone was looking for "sipnab on a remote server, Claude Code on my
    laptop".
  - They could not find the instructions.
  - The section was called *"Scenario 2A — SSH-launched stdio: ad-hoc, zero
    server configuration"*.
  - That is accurate.
  - It is useless to anyone who did not already know that "SSH-launched stdio"
    was the thing they wanted.

  - Measured before changing anything. Task-first headings ran:
    - 90% in `tui-walkthrough.md`,
    - 62% in the cookbook,
    - and **8%** in `mcp-walkthrough.md`.
  - The repo knew how to do this everywhere except its newest surface.
  - Those docs were written from the implementation outward.
  - Researched against [Diátaxis](https://diataxis.fr/how-to-guides/):
    "Choose titles that say exactly what a how-to guide shows".
  - That source also names the deeper fault.
    - `mcp-walkthrough.md` is a set of how-tos wearing a tutorial's name.
    - That is where a label like "2A" comes from.

  - 16 headings renamed.
  - The mechanism is preserved as a subtitle, so nothing accurate is lost.
  - The page opens with an index of tasks.
  - It states that it is a set of independent how-tos, rather than a sequence.
  - `mcp-walkthrough.md` went 8% → 64%.
  - The remainder are legitimately nouns (`Codex CLI`, `Cursor`).
  - That is why the new gate is a per-page ratchet rather than a threshold.
  - Anchors changed.
    - That is acceptable pre-1.0.
    - `link_integrity_test` proved no internal link was left dangling.

### Added
- **Diagrams in the user-facing docs.**
  - `build-site-pages.py` had no mermaid handling at all.
  - So a diagram in a user doc would have shipped to the site as literal fence
    text.
  - The feature silently did not exist there, while working one directory
    over.
  - It now reuses the internals generator's `convert_mermaid`.
  - It sets `has_diagrams`, which gates the 3.4 MB bundle.
  - `mcp-walkthrough.md` gains:
    - a block diagram of the three deployment shapes,
    - and a sequence diagram of the SSH-launched stdio flow.

- **`how_to_headings_stay_task_first`** — a per-page ratchet on the task-first
  ratio.
  - Floors may rise.
  - Lowering one needs an argument.
  - Mutation-tested by restoring the original headings.
    - That drops the walkthrough to 48% and fails the gate.

### Fixed
- **The plugin example tests raced each other.**
  - All five call the same `build_example()`.
  - libtest runs them in parallel.
  - So five concurrent `cargo build`s hit one target directory.
  - They serialize on cargo's package-cache lock.
  - The artifact check does not.
  - So a test could stat the path while another build was still writing it.
    - The error read "build reported success but produced no artifact".
  - It passed on Linux and failed on macOS.
  - That is what a race looks like when you only run it twice.
  - The build now happens once per test binary, behind a `OnceLock`.
  - Confirmed over six clean-slate runs.
  - It is faster: one build rather than five.

- **The plugin example test failed under coverage.**
  - It shells out to `cargo build --target wasm32-unknown-unknown`.
  - That nested build cannot carry `cargo llvm-cov`'s instrumentation.
    - wasm32 ships no `profiler_builtins`.
    - So it fails with `E0463`.
  - Scrubbing the coverage variables from the child environment fixed the
    reproduction I could build locally.
  - It *did not* fix CI.
  - So the flags reach the child by a route that simulation did not cover.

  - Rather than keep guessing at plumbing that cannot be reproduced here, the
    coverage job now skips these tests by name.
    - `cargo-llvm-cov` is not installed locally.
  - That is the same treatment `cli_goldens` already gets, for the same
    reason.
  - They run in full in the CI workflow's plain `cargo test`.
  - Only their coverage contribution is dropped.
  - The wasm artifact was never instrumented anyway.
  - The tests share a `wasm_plugin_` prefix *because* it is the skip filter.
  - The module comment says so.
  - So a rename cannot silently put them back in the coverage run.

### Changed
- **The MCP docs sent remote users down the wrong path.**
  - `docs/mcp.md` said "When the agent runs on a different host, switch to the
    HTTP transport".
  - That points the most common setup at ports, bearer tokens and a systemd
    unit it does not need.
    - The most common setup is Claude Code on a laptop, with captures on a
      server you already SSH into.
  - That setup wants stdio over SSH.
    - Nothing listens on the server.
    - The SSH key is the authentication.
  - The recipe existed, in `mcp-walkthrough.md` scenario 2A.
  - `mcp.md` linked to it nowhere.

  - `mcp.md` now opens with a transport-choice table.
    - It is keyed on *whether anything must keep listening*, rather than on
      where the agent runs.
  - It carries a full step-by-step SSH quick start:
    - each step tagged `[laptop]` or `[server]`,
    - the non-interactive-SSH precheck that prevents the silent hang,
    - a symptom/cause/
      fix table,
    - and the one-line manual invocation that surfaces the error the MCP client
      swallows.
  - The HTTP section now says what it is actually for: a capture that must
    outlive the agent session.
  - It no longer says "remote".

## [0.5.69] - 2026-07-31

### Fixed
- **CI went red on the plugin work in two ways, both from adding a
  feature-gated flag and a test that builds a real wasm32 artifact.**
  - `plugin_example_test` runs `cargo build --target wasm32-unknown-unknown`
    exactly as the docs instruct.
  - That passes locally.
  - It fails on a runner without that target (`can't find crate for std`).
  - So the `Check` and `Coverage` jobs now install it.
  - The test is not weakened. Building the artifact is the whole point of it.

  - Separately, `readme_long_flags_exist_in_cli` enumerates flags from the clap
    command *as built*.
  - So `--plugin` is invisible under a reduced feature set, while the docs
    still describe it.
  - The gate now carries an explicit `FEATURE_GATED` list.
  - So a `#[cfg(feature)]` flag is a deliberate entry, rather than something a
    reader discovers from a red matrix job.

  - Local verification now covers what CI actually runs.
  - That is all eleven feature combinations in the matrix, not just
    `--all-features`.

### Security
- **A hostile plugin could exhaust host memory before the cap was checked.**
  - The WASM host validated `mem.size()` *after* `instantiate_and_start`.
  - But WASM allocates a module's declared minimum linear memory at
    instantiation.
  - So a module declaring 2 GiB was handed 2 GiB, and only then refused.
  - The test that caught it passed, taking 25 seconds to do so.
  - That is what a check that reports a problem after causing it looks like.
  - The cap is now a `wasmi` `StoreLimits`, installed on the store before
    instantiation.
  - So the engine refuses in 0.00s without allocating.
  - Found by adversarial review of the code added earlier in this release.

- **Privilege-drop verification now checks EFFECTIVE uid/gid, not only real.**
  - The effective ids are what the kernel enforces against.
  - They are also what an attacker with code execution inherits.
  - `setuid()` called by root sets real, effective and saved together.
  - So the current sequence cannot diverge.
  - That is why asserting it is worth doing. It costs two syscalls once per
    process.
  - It is the line that catches a future edit that does one of these:
    - switches to `setresuid`,
    - inserts a `seteuid`,
    - or reorders the drop.
  - A half-completed drop would leave every parser in the program running with
    authority it was never meant to have.

### Fixed
- **`site_release_date_matches_changelog` enforced the bug it was written to
  prevent.**
  - It compared `release_date` against the CHANGELOG date for `version`.
  - That is the *crate* version.
  - Meanwhile `download.html` does
    `{% set v = config.extra.published_version %}`.
  - It renders that version beside `release_date` in a single sentence.
  - So at every release cut, the gate demanded the date of a release that did
    not exist yet.
  - Satisfying it would have made /download read "v0.5.68 — released <the day
    0.5.69 was cut>".
  - That is the exact version/published-version conflation the split exists
    to prevent.
  - The gate meant to catch it enforced it.
  - It now reads `published_version`.
  - It is mutation-tested against the date the old gate asked for.

### Added
- **WASM plugin API — third-party dialog detections.**
  - `--plugin <path.wasm>` loads a sandboxed module that contributes its own
    findings.
  - They appear under `plugin_findings` in `--json-dialogs`.
  - Behind the **non-default** `plugins` feature.
  - The stock build gains no interpreter, no dependency, and no flag.

  - The backlog said "D7 rules out Lua; WASM is the path if plugins are ever
    needed".
  - Nobody had tested that conditional.
  - So the spec at `docs/design/wasm-plugin-api.md` answers D7's three
    objections one at a time.
  - It measures the third, rather than arguing it.
    - wasmi costs **+1.56 MB and 15 transitive crates** (4% on 352).
    - That is against a 5.0 MB binary and a public "under 10 MB" claim.
  - It also names the gap the existing three mechanisms leave:
    - The filter DSL selects.
    - The NDJSON pipe reshapes.
    - Exec hooks react.
    - None of them lets a site-specific *detection* report through sipnab's own
      surfaces.

  - A plugin has **no imports at all**: no WASI, filesystem, network or clock.
  - So the sandbox is an empty import table, rather than an allowlist.
  - `a_plugin_that_imports_anything_cannot_instantiate` holds it.
  - Fuel metering cuts off an infinite loop.
  - A fresh instance per dialog stops a plugin carrying state between calls.
    - That keeps findings a pure function of their dialog.
  - sipnab reports every failure against that dialog.
  - A failure never fails the capture.

  - Findings must cite evidence indices, exactly as the built-ins must.
  - That forced a correction while writing it:
    - The input was specified as the `--json-dialogs` document.
    - That document has no message list.
    - So a plugin would have had to produce indices it could not compute.
  - The input now carries the messages.

  - `crates/sipnab-plugin-example` is a worked example detecting short answered
    calls.
  - It is built for `wasm32-unknown-unknown` and exercised end to end:
    - The test runs the documented build command.
    - It loads the artifact.
    - It asserts the finding reaches real CLI output.
  - Across the sample captures, it fires on five.
  - It stays quiet on the 60-second call.

- **The OpenSSF badge answer sheet is now gated.**
  - A badge submission is a self-certification that nobody audits.
  - That is exactly why its claims need something holding them up.
  - `openssf_badge_test` checks the mechanically checkable subset:
    - Cited files exist.
    - The quoted `test_policy` line is still in `CONTRIBUTING.md`.
    - clippy is still deny-on-warning.
    - The named crypto crates are real dependencies.
    - The fuzz-target count and every target name match the directory.
  - That last one would have caught the original error.
  - The sheet first claimed 10 targets, against a real 15.

### Fixed
- **`SUPPORT.md` and `SECURITY.md` disagreed about where to report a
  vulnerability.**
  - `ISSUE_TEMPLATE/config.yml` routes reporters to a GitHub private advisory.
  - `SECURITY.md` asks for email.
  - `SUPPORT.md` asserted the advisory route without checking.
  - Both channels are private, so nothing leaked.
  - But which inbox a report landed in depended on which page the reporter
    read.
  - `SUPPORT.md` now defers to `SECURITY.md`, instead of keeping a second copy
    of the answer.
  - The gate fails if it starts naming a channel `SECURITY.md` does not.
  - **Which route is canonical is still an open question for the maintainer**
  - The docs merely stopped contradicting each other.
- **`js/xss-through-dom` in the hero image swap (CodeQL, high).**
  - The swap shipped in 0.5.68.
  - It stored the animated demo's URL in a `data-animated` attribute.
  - It assigned it to `hero.src`.
  - An image `src` is a script-URL sink.
  - So a DOM-sourced string reaching it is an XSS flow, no matter what the
    value happens to be.
  - "it is a constant I control" describes the current template, not the code.
  - The next edit is under no obligation to keep that promise.
  - The URL now comes from Zola via `get_url(path='demos/01-intro.webp') | json_encode | safe`.
  - That is the same idiom `base.html` already uses for config values.
  - It removes the source, rather than arguing with the sink.
  - The template gate now rejects the data-attribute shape outright.

## [0.5.68] - 2026-07-30

### Added
- **`--json-dialogs` — one JSON object per call, from the CLI.**
  - `--json` has always been a per-message stream.
  - The aggregated per-dialog document existed only over REST and MCP.
  - So the documented way to ask "which calls failed and why" was `--json`
    piped through jq.
  - The reader joined `status_code` back to `call_id` by hand.
  - That stream also carries every provisional response.
  - That is why a bare `100 Trying` turned up under a `state == 'Failed'`
    filter.
  - The filter selects *dialogs*. The output was *messages*.

  - Same document the REST API returns, one compact line per call.
  - It is emitted after capture.
  - Pair with `--no-cli-print` to get only the objects.

- **The dialog document now carries `final_status_code` and
  `final_status_reason`.**
  - Without them, `state` said `Failed`.
  - The reader still had to go back to the message stream to learn whether
    that was a 486, a 503 or a 404.
  - That is the exact workaround the new flag exists to remove.
  - Auth challenges are excluded.
    - So a call challenged and then answered reports 200, not the 401.
  - The reason phrase is verbatim from the wire.
  - [RFC 3261 section 7.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.2)
    leaves it free text. So match on the code.

- **`DialogState::Redirected` — a 3xx is no longer indistinguishable from an
  unanswered call.**
  - [RFC 3261 section 21.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-21.3): a redirect names a Contact the UAC should try instead.
  - The dialog ended. The call did not fail.
  - The retry is a new dialog with a new Call-ID.
  - Before this, no handler matched 3xx at all.
  - So a redirected call kept its pre-answer state, and read as one nobody
    answered.

  - All four state machines redirect now.
  - They are guarded on the pre-answer states, like every other final-response
    transition.
  - So a late or spurious 3xx cannot un-answer a live call.
  - `state == 'Redirected'` works in:
    - the filter DSL,
    - the REST `state` parameter,
    - and the `sipnab_dialogs_total{state}` metric.

  - Adding the variant broke five `match` arms loudly.
  - The compiler found every one.
  - It would have left four hand-written enumerations quietly wrong:
    - two doc pages,
    - a metric list,
    - and a test array.
  - That asymmetry is why `documented_dialog_states_cover_the_enum` now checks
    the pages carry every state.
  - A filter value nobody documents is a filter nobody uses.

- **An auth challenge no longer fails an INVITE dialog, and every
  method-by-response pair is now checked.**
  - All four dialog handlers classify through `response_class()`, instead of
    carrying their own ranges.
  - `every_method_and_class_has_a_declared_transition` drives 14 methods × 75
    registered response codes: 1050 pairs.
  - It checks them against a rule stated per (family, class), rather than a
    transcript.

  - The bug that found:
    - A 401 or 407 on an INVITE set `Failed`.
    - The 2xx that followed could not lift it back out.
    - That transition only admits the pre-answer states.
    - So a challenged call that authenticated and connected reported
      **Failed**.
    - Meanwhile `outcome_code()` correctly reported 200.
  - `domain-primer.md` had documented the intermediate rule all along.
  - `update_register_state` implemented it.
  - The INVITE handler never did.
  - A captured `BYE` hid it by forcing `Completed`.
  - That is why the sample captures read correctly.
  - The calls it misreported were the ones still up, or the ones whose BYE
    never made the capture.
  - In other words: live capture.

  - `SUBSCRIBE` gets the same rule.
  - A challenge no longer terminates a subscription.

  - **3xx remains a known gap, now pinned.**
    - A redirect leaves the dialog in its pre-answer state.
    - sipnab has no `Redirected` variant.
    - Adding one changes the JSON schema, the filter DSL and the TUI column.
  - The matrix records the current behavior.
  - So the gap is a decision on the record.
  - Closing it fails there first.

- **`response_class()` — one classifier, replacing inline ranges in four
  handlers.**
  - The classes: `provisional`, `success`, `redirect`, `challenge`,
    `canceled`, `declined`, `failure`.
  - The dialog state machine answered this with three restated forms, per
    handler:
    - `400..=699` in one arm,
    - `401 | 407` in another,
    - and a bare `487` in a third.
  - Two defects lived in the gaps:
    - A 487 could not move a dialog at all.
    - 3xx was handled nowhere.
  - `response_class_matches_the_documented_table` reads
    `docs/sip-response-codes.md` and holds the two together.
  - So adding a code to the page without teaching the classifier fails.

- **The hero animates, without costing the LCP metric.**
  - The static screenshot stays the `fetchpriority="high"` element.
  - The animated demo swaps in on `load`, once first paint is already
    recorded.
  - Both files are 1200x700. So nothing shifts.
  - The animated image decodes before the swap.
    - So a slow fetch leaves the screenshot up, rather than blanking the hero.
  - `prefers-reduced-motion` skips the swap *and* the fetch.
    - That animation loops forever.

  - We measured video and rejected it.
  - 18 frames of terminal text over 14.2s is a slideshow, not motion.
  - Video codecs have no temporal continuity to exploit.
  - The h264 encodes that beat the 350 KiB lossless WebP do it at SSIM 0.985,
    on the text the demo exists to show.
  - The encode that holds fidelity costs 415 KiB.
  - That is 18% *more* than the WebP already shipping.

- **SIP diagnosis detections 4–7 — missing `ACK`, abandoned/canceled, high
  post-dial delay, registration failure.**
  - The set is complete. A dialog now reports:
    - an answered `INVITE` that was never acknowledged,
    - a call canceled or left without an outcome,
    - ring-back slower than the E.721 target,
    - and a `REGISTER` that was rejected, or granted less time than it asked
      for.
  - Every finding carries the message indices it was drawn from.
  - Every surface renders them from the same structure:
    - `--json`,
    - `--json-dialogs`,
    - REST,
    - MCP,
    - the call report,
    - and both TUI views.

  - Three detections need a threshold.
  - Each is quoted from a numbered clause, rather than chosen:
    - Post-dial delay 11.0 s.
      - Table 2/E.721, 95th-percentile international at normal load.
      - Post-selection delay is `INVITE` to first `18x` under ISDN names.
    - The `ACK` window, 32 s (Timer H).
    - The no-final-response window, 180 s.
      - That is Timer C.
      - Its defining sentence is "the case where an INVITE request never
        generates a final response".
  - `SignalingThresholds` makes all three configurable.

  - The care is in what these *do not* report.
  - A `BYE` suppresses a missing `ACK`.
    - [RFC 3261 section 15](https://www.rfc-editor.org/rfc/rfc3261.html#section-15) means a hangup proves the `ACK` arrived.
    - Without that guard, an ordinary completed call whose capture dropped one
      packet was reported as broken.
    - A TUI snapshot caught that. No unit test would have.
  - A call with no final response is `NoFinalResponse`, never a failure.
    - Timer C bounds it.
    - So in-flight calls at the end of a capture stay quiet.
  - `Expires: 0` is excluded from registration analysis.
    - That is a phone deliberately going offline.

### Fixed
- **`signaling_diagnosis` was never declared in the call-report JSON schema.**
  - `call_report.schema.json` sets `additionalProperties: false`.
  - So every diagnosed call report failed validation.
  - That had been true since detections 1–3 shipped, not since 4–7.
  - The schema test never caught it.
    - Both of its fixtures are healthy calls that emit no diagnosis at all.
    - So the one shape that could fail was the one shape never tested.
  - The field is now fully declared.
  - A test asserts a diagnosed fixture actually carries a diagnosis, before
    validating it.

### Added
- **`SUPPORT.md` and `MAINTAINERS.md`.**
  - The routing already existed.
    - `ISSUE_TEMPLATE/config.yml` has sent questions to Discussions, and
      security reports to a private advisory, for some time.
  - But a reader had to open the YAML to find it.
  - Both files state what is already configured, rather than inventing
    process.
  - That includes the parts nobody enjoys writing down:
    - one maintainer,
    - no SLA,
    - no maintenance branches,
    - no succession plan.

  - Vale now lints both.
    - `CONTRIBUTING.md` and `SECURITY.md` stay out for now.
    - They have 35 alerts between them. That is a backlog, not a gate.
  - codespell covers them.
  - `root_community_file_links_resolve` checks that the six root community
    files' cross-references and anchors resolve.
  - Nothing had been checking those.
    - The link tests walk `docs/` and the Zola content.
    - So a rename of `SECURITY.md` would have broken the sidebar files in
      silence.

### Fixed
- **`explain_response_code()` had drifted from the registry in both
  directions.**
  - It explained **409 Conflict**.
    - That is an [RFC 2543](https://www.rfc-editor.org/rfc/rfc2543.html) code that RFC 3261 removed.
    - It appears in no registry. It is the same phantom Wikipedia lists.
  - It had no explanation at all for three registered codes:
    - **424 Bad Location Information**,
    - **425 Bad Alert Message**,
    - and **430 Flow Failed**.
  - The three are written now.
  - 409 stays, with its obsolescence stated.
    - A capture from an old implementation can still carry one.
    - A reader deserves to be told it is dead, rather than shown nothing.
- **Nine descriptions on the response-code page were table-of-contents
  fragments**
  - Example: "8.3.1. 202 (Accepted) Response Code ." and similar.
  - They came from an extractor that matched a heading in the TOC, instead of
    the body.
  - Re-extracted with the rule that body headings sit at column 0.
  - Only 402 still reads short.
  - "Reserved for future use." is RFC 3261's complete text for it.

- **`docs/sip-header-fields.md` — every header field, and the nineteen compact
  forms pinned to the registry.**
  - All 134 fields from the IANA *Header Fields* registry.
  - Each comes with its compact alias where one exists, and the RFC that
    defines it.
  - It adds [RFC 3261 section 20](https://www.rfc-editor.org/rfc/rfc3261.html#section-20)'s own description for the 47 it defines.

  - The compact forms are the part that matters.
  - [RFC 3261 section 7.3.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.3) makes `v:` and `Via:` exactly equivalent.
  - So a parser that knows only the long form does not merely miss a header.
  - Someone can walk past it deliberately.
  - That is the `y:` STIR/SHAKEN evasion `docs/design/compact-headers-spec.md`
    already records.
  - `COMPACT_HEADERS` carries all nineteen and matches the registry exactly.
  - `compact_headers_match_the_iana_registry` now holds it there.
  - It separately checks that each one actually expands through the parser.
    - A correct table wired to nothing would pass a comparison on its own.

- **`docs/sip-methods.md` — every SIP method, recorded the way the response
  codes are.**
  - All 14 in the IANA *Methods* registry. Each comes with:
    - the RFC section that defines it,
    - a deep link,
    - the RFC's own words,
    - and which of sipnab's four dialog state machines it drives.
  - `INVITE`, `REGISTER` and `SUBSCRIBE` each get their own.
  - The other eleven share a generic one.
  - That is worth knowing before reading a state a method never had semantics
    for.

- **`SipMethod` is pinned to the IANA methods registry.**
  - All 14 registered methods parse to a named variant.
  - Each round-trips to its canonical token.
  - Nothing enforced that before.
  - The failure was silent by construction.
    - An unrecognised method becomes `Custom`.
    - It falls to the generic dialog handler.
    - That is right for a private extension.
    - It is wrong for a registered one nobody noticed.
  - A new registration is now a decision rather than a default.

### Fixed
- **A `487 Request Terminated` with no `CANCEL` in the capture left the dialog
  in `Ringing` forever.**
  - The `487` match arm did nothing unless the dialog was *already*
    `Canceled`.
  - It matches before the `400..=699` arm.
  - So the response did not fall through to `Failed` either.
  - So a canceled call whose CANCEL went uncaptured reported as one still
    waiting for an answer.
  - That is a different diagnosis from the one the wire carried.

  - [RFC 3261 section 21.4.25](https://www.rfc-editor.org/rfc/rfc3261.html#section-21.4.25) says a 487 means the request "was terminated by a
    BYE or CANCEL request".
  - The 487 is itself the proof.
  - Seeing the CANCEL is not a precondition.
    - A CANCEL can take a different path from the response.
    - A capture can start mid-dialog.
    - Sampling can drop it.
  - A 487 whose CSeq method is INVITE now sets `Canceled` from `Trying`,
    `Ringing` or `Canceled`.
  - It is guarded on those pre-answer states, for the same reason the 2xx arm
    is.
    - Once a final 2xx has established the call, the CANCEL has no effect
      ([RFC 3261 section 9](https://www.rfc-editor.org/rfc/rfc3261.html#section-9),
      [section 15](https://www.rfc-editor.org/rfc/rfc3261.html#section-15)).
    - So a late 487 must not un-answer it.

  - Neither path had a test.
  - No sample capture in the repo contains a 487 at all.
  - That is why it survived.
  - Both now have one.

### Added
- **`docs/sip-response-codes.md` — every SIP response code, from the registry
  rather than a summary of it.**
  - All 75 codes in the IANA *Response Codes* registry. Each comes with:
    - its canonical reason phrase,
    - a deep link to the RFC section that defines it,
    - the RFC's own words describing it,
    - and how sipnab classifies it.

  - Sourced from
    <https://www.iana.org/assignments/sip-parameters/sip-parameters-7.csv>.
  - Not from Wikipedia.
    - It disagrees with the registry in five phrases.
    - It lists two codes no registry has.
  - 437 is *Unsupported Credential*, not *Unsupported Certificate*.
    - [RFC 8224 section 6.2.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2.2) names the latter as the previous name.
  - 500 is *Server Internal Error*, not *Internal Server Error*.
  - 202 reads *Accepted (Deprecated)*.
  - 409 and 411 come from RFC 2543, which RFC 3261 obsoleted.

  - IANA leaves `Reference` blank for the 50 codes RFC 3261 defines.
  - It cites an RFC for the other 25.
  - Those 50 line up exactly with the 50 per-code subsections in
    [RFC 3261 section 21](https://www.rfc-editor.org/rfc/rfc3261.html#section-21).
  - That is how we confirmed the convention, rather than assuming it.

  - The classification is the part sipnab needs: `provisional`, `success`,
    `redirect`, `challenge`, `canceled`, `declined`, `failure`.
  - Only the last is a failed call.
  - Folding the others into "failed" loses what an operator acts on:
    - A call that drew a `challenge` and never authenticated is a provisioning
      problem.
    - One that ended `canceled` is a caller who hung up.
    - One that came back `declined` reached a human who said no.

  - The tables sit inside `<!-- vale off -->`.
    - The descriptions quote normative text.
    - That text is not ours to reword for a house style guide.
  - `requestor` joins the codespell ignore list for the same reason.
    - It is RFC 3261's spelling.

### Changed
- **The Vale style package is pinned to a release, and a gate holds it
  there.**
  - `Packages = Google` resolved through the registry to a `releases/latest`
    download URL.
  - CI runs `vale sync` on every job.
  - So every prose gate depended on whatever upstream published most recently,
    with no commit in this repository.
  - A local styles tree is only as fresh as the last manual sync.
  - That means a green local run was not evidence about CI.

  - Google v0.7.0 shipped 2026-07-30 13:43 UTC, mid-session.
  - It rewrote `Google.OxfordComma`'s regex.
  - A rule had been measured, mutation-tested and enabled against the previous
    package.
  - It reported 0 alerts locally and 35 in CI, and main went red.
  - Every GitHub Action and container base image here is pinned by digest, for
    exactly this reason.
  - The style package was the one dependency that floated.

  - `vale_style_package_is_pinned_to_a_release` now fails on:
    - a bare registry name,
    - a `latest` URL,
    - and a URL carrying no `vX.Y.Z`.
  - `build-ci-release.md` gains a section on the prose gates.
    - It had never documented them.
    - Its workflow table described `quality.yml` as coverage and clippy only.

- **The last five backlog rules worked: two enforced, three rejected.**
  - 14 authored alerts, 28 counting the generated mirrors.
  - They split four ways.

  - Enforced after a small pass: **`Google.Ellipses`**
    - Three ellipses stood in for "and so on" in a parenthetical list.

  - **`Google.OxfordComma` was enforced and reverted the same day**
    - The reason matters more than the rule.
    - It was measured, mutation-tested and shipped against a local styles tree
      that was hours stale.
    - `.vale/styles/Google/` is gitignored.
    - CI runs `vale sync` on every job.
    - So CI always has whatever the registry published last.
    - Between that local sync and the push, Google rewrote the rule.
      - The old form was a pattern allowing one word before the conjunction.
      - The new form is lookahead-based, allowing five.
    - Local reported zero. CI failed with 35.
  - Eleven missing serial commas are fixed across both passes.
  - The rest of the new rule's alerts do not distinguish a three-item list from
    a pair.
    - Examples: "found and fixed", "not by packet or by call".
  - So enforcing it would mean suppressing twelve correct sentences.

  - Nothing pins that package.
  - Every enforced rule can change under CI without a commit here.
  - A green local run proves nothing until `vale sync` has run.
  - `.vale.ini` now says so.

  - Rejected, with the reason recorded in `.vale.ini`:

    - **`Google.We` and `Google.FirstPerson`**
      - Every authored alert sits inside quoted user speech.
      - The cookbook opens each recipe with the complaint that sends someone
        looking.
      - Examples: **Problem:** *"We had a spike in failures around 14:00"*,
        *"I can hear them but they can't hear me."*
      - The pronoun is the user's, not the project's.
      - It is the point of the sentence.
      - The one real first-person plural, "a viewer we control", is fixed.
    - **`Google.Ranges`**
      - All four alerts are the same false positive.
      - The token is `(?:from|between)\s\d+\s?-\s?\d+`.
      - So any ISO date after "from" reads as a range.
      - "the sentence dates from 2026-07-25" is parsed as "from 2026 to 07".
      - A repository that writes dates cannot enforce this.

  - Two things were misjudged on the first pass, and corrected:
    - An apparent `OxfordComma` false positive was real.
      - The match started at an odd offset.
      - The list it pointed into genuinely read "two SBOMs, a provenance
        attestation, a GHCR image and a Homebrew formula".
    - `~1-2 us copy` was flagged as the pronoun "us".
      - It meant *microseconds*.
      - It now says so.

- **Present tense where the docs said "will", and `Google.Will` is
  enforced.**
  - 20 authored alerts across 12 files, 38 counting the generated mirrors.
  - Every one was real:
    - "the gates that will reject it" became "the gates that reject it",
    - "it will never under-report" became "it never under-reports".
  - It was the smallest of the four backlog rules worked this session.
  - It was the only one that needed no exception, no suppression and no fork.

- **Semicolons that joined two sentences are now two sentences, and
  `Google.Semicolons` is enforced.**
  - 137 authored alerts across 27 files, 221 counting the generated mirrors.
  - **115 were a semicolon standing between two independent clauses**
    - Example: "The core is synchronous; async exists only at the edges".
    - They read better split.
    - That is the whole of Google's advice here.

  - The other 22 are kept.
  - The rule is blunter than the guidance it cites.
  - Its entire definition is `tokens: [';']`.
  - Semicolons separating list items that carry their own commas are the one
    use Google's own page keeps.
  - This tree has three such lists:
    - the eight pre-commit gates,
    - the bounded-input audit,
    - and the workstream history.
  - Those are bracketed with `<!-- vale Google.Semicolons = NO -->` in place.

  - Three pages are switched off by name instead, with their generated
    mirrors.
  - A comment directive does not reach the content their semicolons live in:
    - `;branch=` and `;tag=` inside SIP headers in a raw-HTML terminal mockup,
    - `;` between CSS declarations in a `style` attribute,
    - and an OpenSIPS `trace_id` URI in a fence indented inside a numbered list
      item.
  - We first tried placing a directive inside the `<pre>`.
    - It injected blank lines into the rendered mockup.
    - That is the failure `mockup_alignment_test` exists to catch.

### Fixed
- **Two capitals after a colon that should have been lowercase**
  - They were in `docs/rest-api.md` and `docs/troubleshooting.md`.
  - There, a bold label introduced a noun phrase rather than a sentence.

  - These came out of working `Google.Colons`.
  - The config listed that rule as 71 backlog alerts.
  - **That rule is now measured and rejected, not deferred.**
  - Its token is `: [A-Z]`: a colon, a space, a capital.
  - It has no exception for any of the three cases the page it links actually
    permits.
  - Of 36 authored alerts, 34 were correct English:
    - 22 where a complete sentence follows the colon (which Google
      capitalises),
    - 9 where an acronym or identifier does (`MOS score`, `SN-01`, `D2`),
    - and 3 a proper noun (`Ubuntu 24.04`, `**Dialogs**`).
  - Enforcing it would have meant lowercasing 34 correct sentences, or
    suppressing them one at a time.
  - `.vale.ini` now carries that breakdown.
  - So the number stops reading as 71 pending defects.

- **Two sentences this session's active-voice pass had broken.**
  - `docs/auth.md` read "an explicit id, so that it a denylist can name
    later".
  - `docs/internals/walkthroughs.md` said "the compiler turns away an MCP
    tool that holds a lock across an await by the compiler before clippy gets
    a word in".
  - Both were substitutions that replaced a passive clause.
  - They left its old subject or agent stranded.
  - Found by reading the surrounding lines while fixing semicolons in the same
    paragraphs.
  - That is the argument for re-reading a rewritten sentence whole.
  - Do not trust that the replaced span was the only part that mattered.

- **Sentence-case headings across the published documentation, enforced.**
  - `Google.Headings` was the largest item in the config's known backlog, at
    311 alerts.
  - That number counted the generated `website/content` mirrors.
  - The authored scope was **156 across 18 files**.
  - 87 were genuine Title Case, and are rewritten.
    - `Build Dependencies` becomes `Build dependencies`.
    - `Exit Codes` becomes `Exit codes`.
  - The rest were the rule not knowing the domain.

  - **No anchor moved and no link changed.**
    - Every slugger in the repo lowercases before slugging.
    - So `## Call List` and `## Call list` both produce `call-list`.
  - Verified rather than assumed: zero link targets added or removed across the
    changed files.

  - Forked as `sipnab.Headings` rather than used as shipped.
  - That follows the `sipnab.LyHyphens` precedent.
  - Google's exception list knows Azure and TypeScript.
  - It does not know:
    - that RTP and DTMF are not words,
    - that `GET` names an HTTP method,
    - or that `488 Not Acceptable Here` is a reason phrase from RFC 3261.
  - Four sets of headings keep their capitalisation behind scoped
    `<!-- vale sipnab.Headings = NO -->` comments.
  - Each comment explains itself where it sits:
    - the literal TOML tables heading each section of the config reference,
    - the alphanumerically numbered sub-sections in the cookbook and the MCP
      walkthrough,
      - Vale reads `10a.` as the first word and lowercases what follows.
      - It handles a plain `13.` correctly.
    - and that SIP reason phrase.

  - Three things are worth knowing before touching this rule again:

  - **An unescaped bracket in the exceptions list silently disables all of
    it.**
    - Vale compiles the list into a regex.
    - So `[capture]` is a character class matching any of `c/a/p/t/u/r/e`.
    - That matches nearly every word in every heading.
    - The authored count fell from 120 to 11, and read like progress.
    - A planted `## A Deliberately Title Cased Heading` went unreported.
    - Escaped, it matches nothing.
    - As a bare word, it pins `## Capture` lowercase.
    - The rule file records all three forms.
  - **The auto-generated vocabulary fights this rule in both directions.**
    - `boolean` and `dialog` sit in `accept.txt` lowercase.
      - So Vale demanded lowercase even at the start of a heading.
    - `Combinators` sits there capitalised, captured from a Title Case heading.
      - So it demanded a capital mid-sentence.
    - Both are the self-referential defect `.vale.ini` already records for
      `Vale.Terms`.
    - The vocabulary was generated from what the docs happened to say.
    - Five entries corrected.
  - **`build-site-pages.py` pins an expected H1 per page and fails closed.**
    - Renaming six page titles aborted the generator, rather than publishing a
      mismatched mirror.
    - Only the expected-H1 field moved.
    - The sidebar label beside it is a separate field.
    - The script warns not to touch it.
    - Changing it silently reorders the docs navigation.

## [0.5.67] - 2026-07-30

### Changed
- **Active voice across the published documentation, and `Google.Passive`
  enforced so it stays that way.**
  - The Vale config had carried this rule disabled, with a note: "866 alerts.
    Worth fixing, unlike the four above — passive voice in a how-to genuinely
    hides who does what. It is a real editing pass, not a config change."
  - Both halves held up.
  - The 866 came from a measurement over the whole tree.
    - It counted the exempt `docs/design`, `docs/research` and
      `docs/superpowers` subtrees.
    - It also counted the generated `website/content` mirrors.
  - The authored, enforced scope was **353 alerts across 29 files**, plus 33 in
    hand-authored site-only pages.
  - All of them are now rewritten to name the actor.
  - `Google.Passive = error` holds the result.

  - Not forked with an exception list, unlike `Google.LyHyphens`.
  - About a fifth of the alerts were adjectives rather than passives.
    - Examples: "is unsigned", "is unchanged", "is malformed", "is unbounded".
    - The rule's `[\w]+ed` catch-all caught them.
  - Excepting those needs one of two things:
    - negative lookahead, which Go's RE2 does not have,
    - or swapping the catch-all for an allowlist of participles. That would
      quietly stop catching every verb nobody thought to list.
  - Rewording won on both counts.
    - "the token is unsigned" became "the token carries no signature".

  - Two places kept their passive, because changing it would have been a lie:
    - A quoted error string (`cursor position could not be read`) is what the
      binary actually prints.
      - So it became inline code rather than prose.
    - In `domain-primer.md`'s table of wrong assumptions, "`cumulative_lost` is
      unsigned" *is* the mistaken belief being cataloged.
      - It reads "has no sign bit" now.
      - That preserves the claim, instead of inverting it.

  - The promotion needed a matching `Google.Passive = NO` in each of the three
    exempt glob sections.
  - Emptying `BasedOnStyles` drops a section's styles.
  - But a rule named explicitly in `[*.md]` comes back on top of that.
  - So the promotion linted all three working-document subtrees (506 alerts),
    until each one switched it off again.
  - Any future promotion needs the same three lines.

### Fixed
- **`docs/rest-api.md` opened by introducing itself twice.**
  - 0.5.55 shipped the commit that merged two REST API pages into one.
  - That commit kept both intros:
    - The same "sipnab includes an optional REST API and Prometheus metrics
      endpoint, enabled with the `api` feature flag." sentence appeared at
      lines 3 and 9.
    - The same "MCP serves the same stores" pointer appeared at lines 5 and 11,
      one as prose and one as a callout.
  - A reader hit the page's first claim, then hit it again four lines later in
    slightly different words.
  - That reads like the page is describing two different things.
  - One intro survives, plus the callout.
  - The callout is the better wayfinding device of the two forms.

  - `wiki_intra_docs_links_resolve` caught the side effect.
    - The page linked `mcp.md` twice.
    - So removing the duplicate removed a real link.
    - The pin went 180 -> 179.
  - Its comment now says how to tell that apart from the failure it exists
    for.
    - A drop nobody can name is the extractor's regex breaking.
    - Editing the number is how that gets missed.
- **Three places claimed the release does not set
  `MACOSX_DEPLOYMENT_TARGET`.**
  - It has set it since 0.5.65.
  - The pin landed in `release.yml` then, alongside
    `published_macos_floors_match_the_toolchain`.
  - The workflow step and the sentences denying it shipped in the same release:
    - `docs/install.md` told readers the floors were incidental compiler
      defaults that nothing in the repository pinned.
    - `website/config.toml` said "release.yml never sets
      MACOSX_DEPLOYMENT_TARGET", directly above the two values it pins.
    - The gate's own doc comment explained that it asks rustc "precisely
      because `release.yml` does not set a deployment target".
      - Its body had already been rewritten to read the workflow's pin.
  - The first of the three was fixed a commit earlier.
  - The other two survived.
  - That is the argument for grepping the claim, rather than the file you
    happened to be reading.
- **The release-artifact counts in `docs/internals/build-ci-release.md` were
  wrong, and now come from the build matrix.**
  - The page said a tag publishes "eight artifacts".
  - It called the `noaudio` builds a `.deb`-only variant.
  - A release publishes twenty-three assets.
  - Fourteen of them are installable:
    - six `.tar.gz`,
    - four `.deb`,
    - four `.rpm`.
  - The `noaudio` builds ship an `.rpm` too.
    - Both packaging steps gate on the target, never on the variant.
  - Neither number had drifted into being wrong:
    - `noaudio` landed 2026-07-07 and gained `.rpm` 2026-07-09.
    - The `.deb`-only sentence was written 2026-07-25.
    - The artifact count was written 2026-07-29.
  - Both were wrong the day they were typed, by reading the matrix and counting
    its rows.
    - Eight is the number of *builds*.
    - It stopped equalling the tarball count the moment a build existed that
      produces packages and no tarball.

  - `release_artifact_counts_match_the_build_matrix` now derives every count
    from the matrix and the packaging steps' own `if` conditions.
  - So the prose cannot restate them freely.
  - It reads the doc's number words and compares numbers.
  - It does not format expected words and string-match.
    - The first version did the latter.
    - Adding one build to the matrix made it panic about its number-word list,
      instead of naming the stale sentence.
  - It also fails when someone deletes a claim rather than correcting it.
  - It refuses to state one count for `.deb` and `.rpm` if their conditions
    ever diverge.

## [0.5.66] - 2026-07-30

### Added
- **SIP problem diagnosis: detections 1–3.**
  - `src/rtp/diagnosis.rs` could say a call had one-way audio.
  - Nothing could say these things:
    - a call failed on a `503` after three retransmitted INVITEs,
    - or a phone had been looping on `401` for an hour without ever
      authenticating.
  - The evidence was always captured, and never read as a diagnosis.
  - `src/sip/diagnosis.rs` now reads it, per the spec shipped in 0.5.62.
  - That spec names these three as the slice carrying the value:
  - **Final failure with cause**
    - The dialog's outcome `4xx`/`5xx`/`6xx`.
    - With the `Reason:` (RFC 3326) and `Warning:` headers. Those usually hold
      the real cause behind a generic code.
    - The *last* failure before any `2xx` wins.
      - A dialog challenged `401` then failed `503` failed on the `503`.
      - A rejected mid-call re-INVITE is not the dialog failing at all.
  - **Authentication loop**
    - Three or more `401`/`407` with no `2xx`.
    - Split into two cases, because the fixes differ:
      - credential failure (client answers, gets re-challenged),
      - and silent drop (client never sends `Authorization`).
    - Two challenges is normal. The first request is unauthenticated by design.
  - **Retransmission storm**
    - A request retransmitted with nothing coming back.
    - Grouped by CSeq *and* top-`Via` branch.
      - CSeq alone would call three distinct INVITEs a storm.
    - Reports count and elapsed span.
      - "7 INVITEs over 32 seconds" is diagnostic.
      - "retransmissions detected" is not.
    - The detection excludes ACK.
      - It is never answered.
      - So counting its repeats would flag every dialog.

  - Every finding names the messages it was drawn from.
  - Those are indices into the dialog's own message list.
  - That is the spec's rule: a detection which cannot cite its evidence is a
    guess the reader has to re-derive.
  - Rendered as `signaling_diagnosis` in the dialog JSON.
  - Omitted entirely when the diagnosis finds nothing.
    - So a healthy dialog serializes exactly as before.
  - Fields for detections 4–7 are absent, rather than always-null.
    - A field that is never populated reads as "checked, nothing found".
    - That would be false.
- **The call report carries the signaling findings.**
  - Text and Markdown both get a Signaling section.
  - It lists each detection with its evidence.
  - That is also what MCP's `get_dialog_report` returns for its non-JSON
    formats.
  - The report labels evidence with the message, rather than printing a bare
    index.
    - JSON emits `[1]`, because a machine will join it against the message
      list.
    - A report pasted into a ticket has no such list to hand.
    - So it reads `#1 503 Service Unavailable`.
  - The report marks an index outside the message list as out-of-range, rather
    than silently dropping it.
    - A quiet drop would make the report claim less evidence than the diagnosis
      found.
- **The TUI call list marks diagnosed dialogs.**
  - A `⚠` appears in the State cell when a dialog has any signaling finding.
  - The spec asked for this "in the style of the existing media badge".
  - There was no existing media badge.
  - Yet `src/tui/call_list.rs` had claimed in its module documentation to show
    "diagnosis warning indicators" for some time.
  - The marker shares the State cell, rather than claiming a twelfth column.
    - A twelfth column would have meant widening the label list, the
      visibility array, the column selector and the width table at three
      breakpoints.
  - It is deliberately only a marker.
    - The call list is a dense scan view.
    - What a badge on a row owes the reader is "this one is worth opening".
- **The TUI call flow points at the evidence.**
  - Each message cited by a detection carries a `[FAILURE]`, `[AUTH]` or
    `[NO-RSP]` tag on its arrow.
  - That is the surface where "evidence, not verdicts" stops being a
    data-model decision.
  - It becomes something a reader sees.
  - A message cited twice keeps both tags.
    - The last detection does not overwrite the first.
  - The tag rides on the arrow, rather than in the annotation zone right of the
    ladder.
    - The reason is already written next to the retransmission-fold count.
    - That zone begins one column left of the rightmost pipe.
    - It is clipped to roughly a single character at 80 columns.
    - So a tag drawn there would be invisible.
    - An invisible "this is where your problem came from" is worse than none.
    - The reader trusts the ladder to be showing them everything.

## [0.5.65] - 2026-07-30

### Added
- **Documentation CI: prose style, spelling, and dead links.**
  - The Rust suite compares documented values against the code that produces
    them. It is thorough at that.
  - But it cannot tell whether a word is misspelled or a URL still resolves.
  - A page of correct-but-dead links fails a reader as hard as a wrong version
    number.
  - Three checks now run in `Quality`:
    - Vale with the Google developer style guide,
    - codespell,
    - and lychee over both the docs Markdown (257 unique links) and the built
      site.
  - The built site is the only pass that can resolve site-absolute URLs.
  - It is also the only one that can see the download page at all, since that
    page is a template.
  - Every exclusion in the three configs records the alert count it produced on
    first run.
  - So a considered exemption is distinguishable from a silenced
    inconvenience.
  - Vale went from 13,892 alerts to zero.
  - The disabled rules are the ones whose advice is wrong here:
    - "spell out SIP" on a SIP analyzer (3,675),
    - "command-line tool" for CLI (171),
    - and American quote placement in prose that quotes exact protocol
      literals (47).

### Changed
- **The macOS floor is now a decision, not an inherited default.**
  - `release.yml` pins `MACOSX_DEPLOYMENT_TARGET` per darwin target.
  - Before, each one took whatever the pinned rustc happens to default to.
  - The values are the current defaults. So no binary changes.
  - What changes is that a toolchain bump can no longer move the published
    floor silently.
  - `published_macos_floors_match_the_toolchain` now compares
    `website/config.toml` against `release.yml`.
  - It also refuses a pinned floor *below* the compiler's own default.
    - That combination would satisfy a naive config-matches-workflow check.
    - It would still promise an OS the binary cannot run on.
- **The Vale config overstated what it was doing.**
  - Five of the eight disabled rules sit at `suggestion` or `warning`
    severity.
  - That is below the enforced `MinAlertLevel = error`.
  - So they reported nothing, whether on or off.
  - But their comments cited counts from a probe run at `suggestion`.
  - That read as though each was suppressing thousands of live alerts.
  - Now:
    - The counts come from the enforced level.
    - The preemptive disables carry that label.
    - The 670-alert backlog that a threshold change would surface is written
      down.
    - The rules that actually fire are listed by name, and verified by
      mutation.

- **The release-artifact reference has one home instead of two.**
  - `/download` held a 19-row artifact table.
  - `docs/install.md` restated it in full.
  - That duplication produced this release's version drift.
    - The download markers moved on one surface and not the other.
    - Two of the three `rpm -i` recipes were never gated at all.
  - Diátaxis puts it plainly: a how-to should "refer to the x reference guide
    for a full list of options" rather than inline it.
  - These now live in `docs/install.md#release-artifacts`:
    - the table,
    - the architecture-name mapping,
    - and the platform floors.
  - `/download` keeps the task paths (installer, per-platform packages, Docker,
    verify), and links to the reference.
  - The docs table uses `<version>` placeholders, rather than 19 concrete
    version strings.
  - So consolidating did not trade one drift surface for a larger one.
- **`docs/install.md` had the same `.rpm` omission as the download page.**
  - Its architecture-naming paragraph said tarballs use one spelling and
    `.deb` packages the other.
  - It never mentioned that `.rpm` packages use the first.
  - That is the identical gap, on the second surface.
  - Having two copies produces exactly that.

### Fixed
- **The two checksum commands on `/download` could only be copied together.**
  - The macOS `shasum` and Linux `sha256sum` recipes shared one terminal block
    and one copy button.
  - So a drag-select or the button took both lines.
  - Whichever command was wrong for the visitor's machine came along with the
    right one.
  - Pasting that into a shell runs a command they did not choose.
  - Each is now its own block with its own copy button, titled by OS.
- **"View install.sh" downloaded the script instead of showing it.**
  - The link pointed at the Pages-served copy.
  - Pages sends that as `application/x-sh` with `nosniff`.
  - So the browser saved a shell script to disk.
  - A link inviting a reader to audit the code before piping it to `sh` must
    not hand them the file to run.
  - `Content-Type` is the server's to set. No markup attribute overrides it.
  - It now points at the GitHub blob view.
  - There the same `website/static/install.sh` renders as text.
- **The verify section justified itself with the product tagline.**
  - "sipnab is a security tool" was the stated reason to check a checksum.
  - That is circular.
  - The reason is that you are about to run a binary fetched over the network,
    and install it into `/usr/local/bin` under `sudo`.
  - Both the section lead and the download-tile hint now say that instead.
- **`/download` invented a macOS floor.**
  - The artifact table said "macOS 12+" for both darwin tarballs.
  - Nothing produced that number.
  - `release.yml` never sets `MACOSX_DEPLOYMENT_TARGET`.
  - So the real floor is whatever the pinned rustc defaults to:
    - 11.0 for `aarch64-apple-darwin`,
    - 10.12 for `x86_64-apple-darwin`.
  - It was wrong for both.
  - Printing one number for both hid the fact that they differ.
  - So an Intel Mac on 10.15 was told to give up on a binary that runs there.
  - The two floors are now config constants.
  - `published_macos_floors_match_the_toolchain` reads them back out of
    `rustc
    --print deployment-target`.
  - That also refuses a hand-written floor on the page.
- **"Every file, one table" was missing two files.**
  - The section heading and the table caption both claimed completeness.
  - They omitted the two CycloneDX SBOMs.
  - Those are the artifacts an auditor opens that table to find.
  - The table lists both now.
  - The `SHA256SUMS.txt` row no longer describes its coverage by row position
    ("every artifact above").
  - Adding rows underneath had quietly falsified that.
- **The verify section told readers a checksum proves authenticity.**
  - "An `OK` line means it's authentic" is wrong in the dangerous direction.
  - A checksum compares a file to a list.
  - So anyone serving both files passes it.
  - The page already said so correctly one paragraph later.
  - `docs/install.md` says it correctly too.
  - So the page contradicted itself on a security claim.
  - Integrity and origin are now two labeled steps.
  - The `gh attestation verify` command moved out of a parenthetical into its
    own copyable block.
- **`/download` hard-coded the repo slug and container image.**
  - `NormB/sipnab` appeared literally in a `gh attestation verify --repo`
    command and a releases-API URL.
  - `ghcr.io/normb/sipnab` appeared in the Docker recipes.
  - Meanwhile `github_url` sat in `config.toml`.
  - A rename would have left copy-pasteable commands aimed at a repository that
    no longer exists.
  - Both come from config now, pinned by `published_repo_slugs_agree`.
  - Two older gates asserted the literal strings.
  - So they directly contradicted the new one.
  - They now check the same intent through config.
- **Copy buttons failed silently.**
  - `navigator.clipboard.writeText` had no rejection handler.
  - So in some cases the button did nothing, and looked identical to a
    successful copy:
    - on an insecure origin,
    - with the permission denied,
    - or with the document unfocused.
  - Failure is now visible.
  - It selects the command as a fallback.
  - The accompanying `&amp;` unescaping was dead code.
    - `getAttribute` already returns decoded values.
    - It would have corrupted any command containing that literal text.
- **Windows visitors got a run-on sentence.**
  - The detector put its advice in the platform-name slot.
  - It rendered "Detected: Windows — use WSL or build from source ·
    Intel/AMD (x86_64 / amd64) — the highlighted choice below is the one you
    want."
  - The advice moved to the note field the iOS branch already used correctly.
- **The architecture name map skipped `.rpm`.**
  - It explained that tarballs and `.deb` files spell the same chip
    differently.
  - It never said which spelling `.rpm` packages use.
  - That left RHEL readers to guess.
  - It also referred to the names by where they sat on screen ("the left name",
    "the middle one").
  - That stops being true when the chips wrap on a narrow viewport.
- **Two of the three `rpm -i` recipes in `docs/install.md` were ungated.**
  - `docs_current_version_markers_match_cargo` pinned `-1.x86_64.rpm`
    literally.
  - So the `-noaudio` and `aarch64` lines in the same section were invisible to
    it.
    - Same copy-paste, same 404 if stale.
  - Verified by reverting the pattern and watching the gate pass with a stale
    version present.
  - The arch and variant are now alternations.
  - So a new package flavor is covered the day it is documented.

## [0.5.64] - 2026-07-29

### Fixed
- **Every download link on `/download` 404ed between a release commit and its
  tag.**
  - The page built its URLs from `config.extra.version`.
  - The Pages step overwrites that from `Cargo.toml` on every build.
  - So the moment a release *commit* landed on main, the site advertised assets
    for a tag nobody had pushed yet.
  - These all pointed at a release that did not exist:
    - the file tiles,
    - the sha256 column,
    - and `SHA256SUMS.txt`.
  - The window is the whole commit → CI → tag → release-build cycle.
  - On 0.5.61 the release commit went red in CI.
  - The v0.5.61 tag went on the commit that fixed it, 31 minutes after the
    release commit.
  - `website/config.toml` now carries `published_version`.
    - That is the last version that exists as a release.
  - The page builds every download link and version badge from it.
  - `site_advertises_only_a_released_version` requires a matching `v<x.y.z>`
    tag.
  - So advertising something unreleased fails the suite, rather than the
    visitor.
- **The documented `curl -fsSL https://www.sipnab.com/install.sh | SIPNAB_VERSION=0.5.63 sh`
  could name an unreleased version.**
  - It is the same defect as the download page, one surface over.
  - `docs_current_version_markers_match_cargo` gated the docs' version markers
    against `Cargo.toml`.
  - Three of them are copy-pasteable download instructions:
    - `SIPNAB_VERSION=`,
    - `e.g. <version>`,
    - `rpm -i sipnab-<v>`.
  - At a release commit, they would name the new version while nothing was
    published.
  - So a reader copying the first line got a 404 from `install.sh`.
  - Those three now track `published_version`.
  - The `sipnab <version> (<hash>)` samples still track the crate.
    - They show what a build of this tree prints.
  - One gate was serving two different facts.
- **CI could not run the new release gate at all.**
  - `actions/checkout` fetches no tags.
  - So `site_advertises_only_a_released_version` saw zero and refused to
    answer.
  - That was correct, but it turned CI red on the 0.5.64 release commit.
  - The three checkouts that run the suite now fetch full history.
  - So the gate is real in CI, rather than skipped where it matters most.
  - The assertion message had named this exact failure mode ("a shallow clone
    fetches no tags") before it happened.
- **The latest-version `curl` on `/download` rendered as prose.**
  - It sat inline in a paragraph.
  - The fetch-and-verify command directly above it sits in a terminal block.
  - So it could not be copied cleanly.
  - It now has the same block treatment and a copy button.

## [0.5.63] - 2026-07-29

### Added
- **`pre-push` refuses a `v*` tag whose commit's CI is not green.**
  - A tag is not a request to build.
  - It publishes these, from whatever that commit contains:
    - eight artifacts,
    - checksums,
    - two SBOMs,
    - a provenance attestation,
    - a GHCR image,
    - and a Homebrew formula.
  - Until now the only safeguard was whoever was tagging remembering to look.
  - That failed once already: the 0.5.61 release commit went red in
    `Features (tls)`.
  - The gate blocks:
    - a failed run,
    - runs still in flight,
    - and a commit with no runs at all.
  - It skips with a warning when `gh` is unavailable.
    - Forcing `SKIP_FMT_HOOK=1` would switch off every other gate too.
  - Six scenarios cover it against a stubbed `gh`.
  - It was verified against the real repository in both directions:
    - the red 0.5.61 commit is blocked,
    - and the green 0.5.62 one passes.

### Changed
- **The release runbook documents the order.**
  - It opened with "a release is a pushed `v*` tag".
  - Its diagram started at the tag push.
  - So a reader following it literally would publish from an unverified commit.
- **The `## [0.5.211] - 2026-10-11` convention is written down**, next to the
  gate that depends on it.
  - `no_changelog_entry_precedes_its_version_heading` accepts that heading.
  - That is what lets work accumulate between releases without orphaning
    entries under no version at all.

## [0.5.62] - 2026-07-29

### Added
- **Spec for SIP problem diagnosis**
  - It is the signaling-side complement to `rtp/diagnosis.rs`.
  - That module can already report one-way audio and NAT mismatch.
  - It cannot say a call failed on a `503` after three retransmitted INVITEs.
  - `docs/design/sip-problem-diagnosis.md` scopes:
    - seven detections in build order,
    - the `SignalingDiagnosis` shape,
    - and where each surface renders it.
  - Two rules are load-bearing:
    - Every detection names the messages it is drawn from.
    - A truncated capture is reported as unknown, rather than as failure.
  - Not implemented.
- **`pre-push` now checks reduced feature combinations** (`tls`, `api`,
  `wasm`).
  - Everything else in that hook builds with `--all-features`.
  - That is blind to `#[cfg]`-gating rot by construction.
  - That rot broke `Features (tls)` on the 0.5.61 release commit.
  - It cost a red `main`, a fix commit and a delayed release, for something a
    three-second check catches.
  - A combination the crate does not define is skipped.
  - That is the way the fuzz gate skips a missing `fuzz/`.

### Changed
- **Four more coverage counters pinned to reality.**
  - This measured the whole class, rather than the two fixed last time:
    - wiki links `>= 40` against a true 179,
    - documentation tables `>= 40` against 292,
    - tracked markdown files `>= 50` against 93,
    - and changelog version headings `>= 10` against 85.
  - The last of those was in the gate added one day earlier *to fix this defect
    class*.
  - The first three are exact pins.
  - The changelog count keeps a floor, tightened to 80.
    - It grows by one on every release.
    - Pinning it would put a mandatory edit on the release path.
- **The design-status gate now checks the doc's subject**
  - That is the flag in its H1, rather than every flag it mentions.
  - A spec legitimately references existing flags while describing something
    unbuilt.
  - The first draft reported three findings for one contradiction.

## [0.5.61] - 2026-07-29

### Fixed
- **A design doc told readers a shipped feature did not exist.**
  - `docs/design/dialog-tracking-modes.md` read "**Status:** spec, not yet
    implemented".
  - It said that for six releases after `--dialog-track` shipped in 0.5.54.
  - Meanwhile:
    - `src/cli.rs` declared it,
    - `cli_flag_behavior_test` exercised it under a section header citing that
      page,
    - and `dialog_store.rs` pointed readers at it for the design.
  - `docs/internals/README.md` had even recorded the drift.
  - So it was noticed, and left.
  - `an_unimplemented_design_doc_does_not_name_a_shipped_flag` now fails when a
    design doc calls itself unimplemented while naming a long flag `Cli`
    accepts.

### Changed
- **Two coverage counters were floored far below reality.**
  - `every_docs_page_is_linked_from_the_index` asserted `checked >= 10` against
    a true 28.
    - The gate audit reported that floor as "10 against a true 19".
    - The fix widened the walk to recurse, without touching the floor.
    - That left the guard looser than when it was flagged.
  - `packaging_scripts_reference_existing_paths` asserted `>= 10` against a
    true 52.
    - So four fifths of the packaging references could stop being checked
      silently.
  - Both are exact pins now.
  - That matches how `linked_code_targets_exist` pins its link count.
  - A DROP is the failure. That is the only direction that matters.
  - Verified by mutation:
    - A non-recursive docs walk sees 19 pages, the audit's original number.
    - The pin catches what the floor allowed.

## [0.5.60] - 2026-07-29

### Fixed
- **A malformed response could permanently mislabel a real dialog.**
  - `SipDialog::new` fabricated `SipMethod::Custom("UNKNOWN")` when a response
    carried no parseable `CSeq`.
  - `method` is set once at creation and never corrected.
  - Dialogs are keyed by Call-ID.
  - So such a response arriving *before* the INVITE created a dialog labeled
    `UNKNOWN`.
  - The genuine INVITE then matched that entry.
  - It left the label wrong for the rest of the capture.
  - `dialog_store`'s INVITE-specific matching stops working on that dialog.
  - Every per-method count, filter and export reports it under a method nothing
    sent.
  - A message whose method cannot be determined now creates no dialog.
    - That is exactly what one without a Call-ID already did.
  - The message is still captured, counted and searchable.
  - Only the correlation that could not be established is withheld.
  - That leaves the later INVITE free to create the dialog correctly.

- **The SIPp scenario export could write an invented SIP method onto the
  wire.**
  - `tui/save.rs` substituted the literal `UNKNOWN` when a request's method was
    absent.
  - Both arms write it straight into the scenario:
    - a `<send>` request line,
    - and a `<recv request="UNKNOWN">`.
  - So the export produced something SIPp will run and a peer will reject.
  - A request whose method cannot be parsed is now skipped.
  - (`parse_first_line` sets `Some(..)` for every request it accepts. So this
    was unreachable.
    - It is written as a skip because the alternative is only safe while that
      stays true.
    - Nothing here would notice if it stopped.)

### Changed
- **Thread teardown is documented, not just enforced.**
  - The rule: every fatal exit after `start_capture()` goes through
    `capture::stop_and_join()`.
  - A test enforced it.
  - ThreadSanitizer enforced it by treating `thread leak` as fatal.
  - But nothing wrote it down.
  - `threading.md` had Topology, Named threads, Lock discipline and Channels.
  - It had no section on how a thread *ends*.
  - It now has one.
  - `invariants.md` gains invariant "A fatal exit never abandons the capture
    thread".
  - Enforcement without documentation is how the next person reintroduces the
    defect.
- **`WAIVED` now ratchets both ways.**
  - Its doc comment claimed to mirror the `KNOWN_UNTESTED` convention in
    `flag_coverage_test.rs`.
  - That convention fails when a listed flag *becomes* tested.
  - That is the half that caught `--chroot`.
  - `WAIVED` only checked that a waiver named a real flag.
  - So a flag that later gained examples stayed excused forever.
  - Both gates now measure examples through one shared helper.
  - So the ratchet cannot disagree with the gate it ratchets against.
  - Nothing was stale when this landed.
  - A ratchet is installed before it is needed.

## [0.5.59] - 2026-07-29

### Added
- **`no_changelog_entry_precedes_its_version_heading`** — a gate for a blind
  spot in this file's own guard.
  - `site_release_date_matches_changelog` searches for the heading naming the
    current site version, and asserts its date.
  - That says nothing about the entries.
  - A `### Added` block belonging to no `## [x.y.z]` at all satisfies it.
  - The heading it looks for is still further down.
  - That happened here:
    - An edit replaced the `## [Unreleased]` heading along with the text it
      anchored on.
    - That orphaned two sections under the file header.
    - It survived a commit, a push and a full CI run.
    - The changelog's own gate was green throughout.

- **Metrics-only token scope for the REST API.**
  - `s2` tokens carry an optional `scope` claim alongside `aud`.
  - `--token-scope metrics` mints a credential that reaches `GET /metrics`.
  - It returns `401` everywhere else.
  - This is a TLS-decrypting capture tool.
  - So `/v1/dialogs` and `/v1/streams` return message bodies: the call content.
  - Until now, a monitoring system that needed one counter had to be trusted
    with all of it.
  - No existing token or deployment is narrowed:
    - `full` is the default, and satisfies every requirement.
    - An absent claim means `full`.
    - Static `--api-key` secrets remain `full`.
  - The claim is signed.
  - Editing the payload cannot widen it.
  - Routes default to demanding `full`.
    - That is the restrictive direction.
    - A route added later inherits "full tokens only".
    - It does not quietly accept a scrape-only credential.

### Changed
- **BREAKING (log format): the fail2ban `method=` field is now quoted too, and
  `-` means absent.**
  - 0.5.58 routed the `ua=` field through a single absent-marker renderer.
  - It left `method=` behind.
  - There the same defect was live twice over:
    - An absent method rendered as `UNKNOWN` on the scanner path.
    - It rendered as `-` on the kill-target path.
    - So two lines describing identical input disagreed about what absence
      looks like.
  - `SipMethod::Custom` can hold either spelling.
    - It keeps whatever token preceded the first space on the request line.
    - So neither was safe as a marker.
  - Both fields now go through `render_absent`.
  - That makes the "one place decides" claim on that function true, rather than
    aspirational.
  - `src=` stays unquoted.
    - It is a parsed IP address, not text from the wire.
  - The documented `failregex` anchors on `src=<HOST>`, and is unaffected.

## [0.5.58] - 2026-07-29

### Fixed
- **Every fatal startup path abandoned the running capture thread.**
  - `bootstrap::launch` spawns the capture thread *before* these steps:
    - the readiness hand-shake,
    - the chroot,
    - and the privilege drop.
  - All nineteen fatal exits from there on called `std::process::exit`.
  - That joins nothing.
  - So the process died with a capture thread still running, and still holding
    an open capture source.
  - `BatchRunner::new` had four more of the same shape.
  - It could not fix them locally, because it does not own the handle.
  - `sipnab -I
    <missing-file>` — a mistyped filename — was enough to produce one.
  - So was an unusable `--chroot`.
  - All twenty-three paths now go through `capture::stop_and_join`.
    - It sets the shutdown flag.
    - It drops the receiver.
    - It joins.
  - `BatchRunner::new` returns a `PlanError`.
  - So `batch::run` can clean up in the scope holding both the handle and the
    receiver.
  - Exit codes and messages stay the same.
  - A HEP listener blocked on its socket still exits in milliseconds, rather
    than hanging the join.

- **`unknown` no longer stands in for an absent header.**
  - Three spellings of the same condition were in the tree at once:
    - `"unknown"` in the fail2ban path,
    - `""` in `ScannerAlert`,
    - `"-"` in the kill-target alert.
  - So the same missing `User-Agent` read differently, depending on which line
    printed it.
  - `ScannerAlert::ua` and `format_scanner_event`'s `ua` are now `Option`.
  - A single `output::render_absent` decides how absence renders.
  - A `REFER` carrying no `Refer-To` now records
    `SdpEvent::Transfer { target: None }`.
    - It used to record a transfer to a party literally named "unknown".
    - A URI-typed field should not be made to hold a non-URI.
  - JSON output already emitted `null`, and that does not change.

### Changed
- **BREAKING (log format): the fail2ban `ua=` field is now quoted, and `-`
  means absent.**
  - A scanner line reads
    `2026-07-29 14:03:07 sipnab[4242]: scanner_detected src=203.0.113.42 ua="friendly-scanner" method=OPTIONS`.
  - A request with no `User-Agent` reads `ua=-`.
  - That is distinct from a client sending the string `-`, which renders as
    `"-"`.
  - The documented `failregex` anchors on `src=<HOST>`, and is unaffected.
  - A custom filter that captures `ua=(\S+)` will need the quotes.
  - Quoting closes a field-injection hole at the same time:
    - `sanitize_log_value` strips CR/LF. So a forged *line* was impossible.
    - But the fields are space-separated.
    - A `User-Agent` of `evil method=REGISTER src=1.2.3.4` produced a line
      carrying two `src=` values.
    - The second was attacker-chosen, in the output that feeds a ban decision.
  - The renderer escapes embedded `"` and `\`.

- **Release downloads say which one you want.**
  - A release page lists twenty-odd files.
  - Their Linux names carry `unknown-linux-gnu`.
    - That is the *vendor* field of the Rust target triple.
    - It is the canonical value for "no specific vendor".
    - That is why the macOS files say `apple` in the same position.
  - Nothing on the page explained it, or said which to take.
  - `ops/release/platform-table.sh` now renders a table into the release body.
  - It is derived from the artifacts that actually built, rather than a
    hand-kept list.
  - So it cannot advertise a missing build, or omit a new one.
  - An unmapped target fails the release step.
  - Filenames are deliberately unchanged:
    - They match `rustc -vV`.
    - They are what `SHA256SUMS.txt` and the provenance attestation cover.
    - `install.sh` constructs them.

- **ThreadSanitizer is now meaningful on this codebase.**
  - The `sanitizers.yml` job reported a data race on the file-capture path.
  - It was **mimalloc**, which `src/main.rs` installs as the global allocator.
  - mimalloc is C compiled by the `cc` crate.
  - `-Zsanitizer=thread` instruments Rust only.
  - So TSan sees neither of these:
    - its alloc/free (no shadow reset on a recycled block),
    - nor its internal cross-thread synchronisation.
  - Every block handed from one thread to another reads as a race.
  - The reported stacks named `read` and `Vec::append_elements_unreserved`,
    with no allocator frame anywhere.
  - So no suppression could have matched it.
  - The allocator is now dropped under `--cfg sipnab_tsan`.
  - Only that job sets it.
  - **the shipped binary is unchanged**
  - All five sanitizer suites run clean:
    - 58 tests,
    - zero races,
    - zero leaked threads.

- **The sanitizer gate could not fail correctly, in either direction.**
  - Its verdict lived inline in the workflow.
  - There, `run:` blocks execute under `bash -e -o pipefail`.
  - A bare
    `grep -hoE 'WARNING: ThreadSanitizer: [a-z -]+' $LOGS | sort -u | while read -r w`
    warning loop exited 1 when there were **no**
    findings.
  - That killed the step before it printed anything.
  - So the job failed silently on a clean tree.
  - It passed while a thread leak was present.
  - Its instrumentation guard had the mirror-image bug.
    - `grep -q` closed the pipe on a still-writing `nm`.
    - The resulting SIGPIPE read as "not instrumented".
  - Both now live in `ops/tsan/verdict.sh`, with `ops/tsan/test-verdict.sh`
    beside it.
  - A `tsan-verdict` job runs the eight scenarios on every push.
    - It does not run only inside the weekly job they gate.
  - `thread
    leak` is in the fatal set, rather than tolerated.

- **The test harness reported a timeout it had never waited out.**
  - When a spawned API server died, its stderr closed.
  - The `Disconnected` arm then broke to a panic naming the whole budget.
  - It said "did not report a listening address within 180s", for a suite that
    finished in 55s.
  - It now reports the child's exit status, which is the actual cause.

- Legacy-gate audit, tiers D and E (27 findings):
  - the shared CommonMark lexer behind the docs gates,
  - WASM exports derived from `src/wasm.rs` rather than a hand-kept list,
  - pre-commit and pre-push hooks executed rather than grepped,
  - and the license-election table deduplicated.
  - We verified each fix by reintroducing the demonstrated defect, and
    observing the gate fire.

## [0.5.57] - 2026-07-29

### Fixed
- **The installer never verified a checksum on macOS.**
  - `verify_checksum` has three branches:
    - `sha256sum`,
    - `shasum`,
    - and a refusal when neither exists.
  - Every test ran under a PATH that always had the first.
  - So two of the three never executed.
  - On a macOS-shaped PATH, the function returned success for an artifact whose
    recorded digest was all zeros.
  - **a tampered download installed silently**
    - That was on a platform with its own published tarballs.
  - Each branch is now exercised under a PATH exposing exactly one tool.
  - The no-tool case asserts refusal.
  - An installer that cannot verify must not install.

- **The Homebrew formula could ship each URL with another architecture's
  digest.**
  - Its test grepped for each checksum anywhere in the document.
  - That says nothing about which URL carries it.
  - All four pairs could be rotated, and the test passed.
  - Meanwhile every `brew install` aborted on a sha256 mismatch.
  - The URL and its digest are now compared as a pair.

- **`.unwrap()`/`.expect()` were unbanned across ~10,800 production lines.**
  - The pre-commit scanner treated the first `#[cfg(test)]` in a file as
    entering test code.
  - It never left.
  - So a per-item attribute above a `use` exempted everything below it.
  - That affected eleven files under `src/`.
  - One latched at line 23 of 1659.
  - The exemption is now scoped to the item the attribute annotates.
  - The clean tree reports zero.
  - So this was a gate that could not have found a violation, rather than one
    that found none.

- **The container image could ship unattested.**
  - The gate asserted `docker.yml` contains
    `actions/attest-build-provenance@`.
  - That stays true when the step is commented out.
  - The workflow never verified the attestation it created.
  - Meanwhile the download page tells users to run `gh attestation verify`.
  - The gate now reads live steps.
  - `docker.yml` verifies its own attestation, the way `release.yml` has since
    0.5.49.

- **A release could publish no tarball for a target while the gate stayed
  green.**
  - `installer_targets_match_release_matrix` compared the build matrix.
  - It did not compare the packaging step that actually produces a tarball.
  - Excluding a target from packaging left every `install.sh` run for that
    platform 404ing.

### Changed
- **Dependencies:** `aes` 0.9.1 → 0.9.2, `clap_complete` 4.6.7 → 4.6.8,
  `jsonschema` 0.49.1 → 0.49.2 (patch).
  - `THIRD-PARTY-NOTICES.md` regenerated.

- **Every code fence declares its language.**
  - An unlabeled fence still gets a copy button on every surface.
  - But the one-command gate only reads fences whose info string names a shell.
  - So unlabeled shell blocks were invisible to it.
  - Output, transcripts and diagrams are labeled `text` deliberately.
  - Labeling them `bash` would put an unrunnable block under a gate demanding
    it be one command.

### Internal
- Coverage floors that sat far below the truth are now exact, or near it.
  - One asserted a corpus of at least 40 links, where 265 existed.
  - So an extractor that stopped matching most of its corpus still passed.
  - Measured: narrowing it to read one tree instead of thirteen drops it to
    136 links.
  - That is above the old floor.
- `ci_success_gates_every_job` matched job ids against this repository's
  naming style, rather than the charset GitHub accepts.
  - So a job named with an underscore could fail on every push.
  - Meanwhile the single required check reported green.
- Pre-commit gate 5 printed `OK` after comparing nothing.
  - Both of its greps could return empty.
  - The comparison loop could iterate zero times.

## [0.5.56] - 2026-07-28

### Fixed
- **`--call-report` wrote terminal escape codes instead of a report.**
  - Consider
    `sipnab -I capture.pcap --call-report <id> --markdown > report.md`.
  - That form is published in six places.
  - It launched the TUI.
  - It put 122 bytes of alt-screen and mouse-tracking sequences into
    `report.md`.
  - It then exited 0.
  - Measured against the release binary on a pty:
    - 6911 bytes with `-N`,
    - 122 without.

  - The TUI did not override the flag. The flag was discarded.
  - `call_report` is read in exactly one place, the batch runner.
  - The TUI path never reaches it.
  - The CLI already stated the contract.
    - `Cli::validate` waives the `-N` requirement for `--call-report`.
    - The reason given is that the flag "implies non-interactive output".
    - Nothing applied it.
  - `Cli::normalize` now applies it once, at the parse boundary.
  - So these all read one settled value:
    - the run-mode selector,
    - the three output gates in the batch runner,
    - and log suppression.
  - The documented form is now byte-identical to the `-N` form.
  - `--report`/`--json` alongside `--call-report` now emit output.
  - Previously they produced none.

- **Nine documentation statements were false against the shipped code.**
  - Two broke things silently:
    - `GET /v1/dialogs` documented its rows as `from`/`to`.
      - The endpoint emits `from_user`/`to_user`.
      - So a client written to the page got `undefined` for the two most-used
        fields.
      - The documented `jq` CSV export produced two empty columns.
    - `tail_dialogs` told MCP clients `source_exhausted` "is always false".
      - It is implemented and wired.
      - It is the field an agent polls to learn a replay finished.
  - Also corrected:
    - the `sipnab_rtp_streams_active` definition.
      - The `--api` and `--metrics` servers count different things under one
        name.
      - So an alert threshold does not transfer between scrape targets.
    - the un-wired counters' failure modes,
    - and a feature table that omitted `metrics` entirely.

- **Site links with anchors did not resolve.**
  - GitHub and Zola slugify the same heading differently.
    - GitHub drops an em dash and keeps its spaces.
    - Zola collapses the run.
  - So anchors written for GitHub died on the site.
  - The generator now translates them, including same-page links.

### Changed
- **A fenced code block is one clipboard payload.**
  - Every surface puts a single copy button on a fence, and copies the whole
    body.
  - So a block holding two recipes handed the reader both.
  - Mostly that was untidy. Not always.
    - One block's second command was
      `openssl rand -hex 32 > /etc/sipnab/mcp-token`.
    - That destroys a live MCP bearer token.
  - 135 blocks across 26 files are now one of these:
    - one command each,
    - an ordered procedure that declares itself,
    - or a list with inline code, which carries no copy button anywhere.

- **`docs/` is the single source for the operator pages.**
  - Ten page pairs were hand-maintained on both sides, and had drifted.
  - The site's Filter DSL page carried fourteen operational recipes `docs/` did
    not.
  - So every wiki reader got that page without them.
  - `benchmarks.md` stays deliberately un-generated.
    - Its two copies frame the numbers differently, on purpose.

- **Supply chain.**
  - Every GitHub Action and container base image is pinned by commit SHA or
    digest.
  - That includes the `container:` images that build the released gnu binaries
    and `.deb` packages.
  - Workflow tokens are least-privilege.
  - Only the job that needs write permission restates it.

  - `dependabot.yml` covers all eight Dockerfiles, rather than the root one.
  - So the pins are maintained, rather than frozen.

- **`docs/install.md` now states that `gh attestation verify` needs `gh`
  2.49.**
  - Below that version it prints help text and exits 0.
  - So the documented verification step reads as success while checking
    nothing.

### Internal
- Fourteen CI gates were found asserting a proxy, rather than the thing they
  claimed to check.
  - Each was green because of the substitution:
    - a feature table gated on `README.md` alone,
    - a link check blind to anchors, floored below the real card count,
    - a registry floored one under its size,
    - a slug rule unioned across three renderers, on a page only one renders,
    - `.yml` standing in for "is a workflow",
    - `no_tui` standing in for "batch mode",
    - a step's name standing in for the step still failing the build,
    - and a directory walk counting gitignored output.
  - All are now derived from the artifact:
    - the generator's own banner,
    - the real card array,
    - `git ls-files`,
    - the renderer's own slug rule.
  - Each was observed failing on the specific defect before being accepted.
  - `docs/design/lessons.md` records the rule and its corollary.

## [0.5.55] - 2026-07-28

### Added
- **Two `docs/` pages were linked from the index by nothing.**
  - `architecture.md` (169 lines, and published to the wiki) and `backers.md`
    were both reachable only if you already knew they existed.
  - Neither was broken or stale. That is why nothing noticed.
  - An unreferenced file looks exactly like a file nobody needs.
  - Both are linked now.
  - `every_docs_page_is_linked_from_the_index` fails on any `docs/*.md` the
    index does not reach.

- **`docs/mcp.md`'s tool table listed 7 of the 11 tools the server
  registers.**
  - `search_messages`, `tail_dialogs` and `security_findings` were documented
    in the prose below it, but missing from the table.
  - `stats` was absent from both copies of the page.
  - Nothing was factually wrong.
  - But a reader scanning the table for what MCP can do would not have learned
    those tools exist.
  - The table now carries all 11, plus a Parameters column.
  - `mcp_tool_table_lists_every_registered_tool` derives the truth from the
    `name` of each `#[tool]` attribute in `src/mcp/server.rs`.
  - It does not use a second hand-written list.

- **The REST API page was two divergent documents; now it is one.**
  - `docs/rest-api.md` was 430 lines, and the site's was 893.
  - They shared 5 of their 17 commands.
  - Each side held whole sections the other did not:
    - The site had the richer endpoint reference, and a four-step
      getting-started.
    - `docs/` uniquely had Status codes, the curl+jq recipes, the Prometheus
      scrape config, and Client examples.
  - Merged to 960 lines, keeping the better of each.
  - The docs' bind-address section replaces the site's thinner Connection
    Limits.
    - It also explains the base URL, the loopback default and the `/v1/`
      prefix.
  - The wiki page goes from 430 lines to 961.

- **The wiki cookbook is no longer a third of the real one.**
  - `docs/examples.md` and the site's Cookbook were maintained by hand.
  - They had drifted almost completely apart: 740 lines against 122, sharing 2
    of their 36 commands.
  - The wiki renders from `docs/`.
  - So wiki readers were served the short version, as though it were the whole
    cookbook.
  - Nothing was broken and nothing was stale.
  - So nothing could have noticed.

  - `docs/examples.md` is now the single source.
    - It has 857 lines: the 14 long-form recipes, plus the dense one-liner
      quick-reference that only ever existed in `docs/`.
  - `scripts/build-site-cookbook.py` generates the site page from it.
  - `cookbook_mirror_is_current` re-runs the generator.
  - It fails if the committed mirror is stale.
  - That matches how `docs/internals/` already works.

- **CycloneDX SBOMs ship with every release**
  - `SHA256SUMS.txt` and the sigstore attestation cover them.
  - There are two of them, because sipnab ships as two binaries:
    - `sipnab-<version>.cdx.json` for the binary,
    - and `sipnab-audio-<version>.cdx.json` for the playback plugin.
  - The plugin is a separate workspace crate, loaded with `dlopen`.
  - It pulls in seven dependencies the main crate's graph does not contain at
    all:
    - `alsa`,
    - `alsa-sys`,
    - `cpal`,
    - `dasp_sample`,
    - `num-bigint`,
    - `num-rational`,
    - `rodio`.
  - An SBOM of the main crate alone would have omitted exactly the C-adjacent
    dependencies a vulnerability scan looks for.
  - It would still have appeared complete.

  - The binary SBOM is built with `--features full` deliberately.
  - The `noaudio` artifacts resolve a strict subset.
    - Measured: the two differ by exactly one component, `libloading`.
  - So one document over-covers, rather than under-covers, every binary
    published.

- **OpenSSF Scorecard** (`scorecard.yml`) analyses supply-chain posture.
  - It runs on every push to `main`, on branch-protection changes, and weekly.
  - Report-only, and deliberately not a gate.
    - Scorecard grades practices.
    - Several of its checks are questions this project has already answered
      differently, on purpose.
  - Its value is being an outside opinion.
  - It notices posture drift that no in-repo test was written for.

- **`docs/install.md` now explains how to verify a download**
  - It covers:
    - checksum,
    - `gh attestation verify`,
    - and feeding either SBOM to a scanner.
  - The release had been attesting every artifact since 0.5.49, without
    telling anyone how to check one.

### Fixed
- **`packaging_scripts_reference_existing_paths` flagged a build output as a
  missing input.**
  - `pages.yml` names `website/public`, Zola's render target.
  - That is absent from a fresh checkout.
  - So the test passed on a machine that had built the site, and failed in CI.
  - An explicit list now skips build outputs.
  - Deliberately not "skip anything git does not track".
    - A stale reference to a moved file is untracked too.
    - That is the exact bug the test exists to catch.
- **The one required status check on `main` did not cover three of the seven
  CI jobs.**
  - `ci-success` exists to be a single aggregate gate.
  - Its comment says it is "green only if every other job succeeded".
  - But its `needs:` list named four jobs.
  - Three jobs sat outside it:
    - `install-sh` (the test suite for the installer sipnab.com serves),
    - `deb-package`,
    - and the new `homebrew-formula` job.
  - Any of them could fail with the required check still green, and the branch
    still mergeable.
  - `needs:` now lists every job.
  - `ci_success_gates_every_job` compares it against the jobs actually defined
    in the file.
  - So a job added later either joins the gate, or fails the test.
- **`packaging/homebrew/test-update-formula.sh` had never run.**
  - It has 21 assertions covering the Homebrew formula generator.
  - That generator runs on every release.
  - The only reference to the file anywhere in the repo was its own header
    comment, saying how to run it.
  - Its deb-builder sibling has had a CI job all along.
  - It now has one too.
  - It passes 21/21.
- **The source-install wrapper was putting a second, dev-only binary in your
  `~/.cargo/bin`.**
  - It ran `cargo install --path .`.
  - That installs *every* `[[bin]]` whose `required-features` are satisfied.
  - `gen_fixture` is the test fixture generator.
  - It declares `required-features = ["native"]`.
  - `native` is a default feature. So it qualified.
  - Anyone who used the script got `gen_fixture` on their `PATH`, alongside
    `sipnab`.
  - Now `--bin sipnab`.

  - Verified by installing into a throwaway `--root` both ways:
    - With the flag, only `sipnab` appears.
    - Without it, `gen_fixture` and `sipnab` both do.

### Removed
- **`contrib/rpm/sipnab.spec` is gone.**
  - `build-rpm.sh` writes its own spec into the rpmbuild tree at build time.
  - So nothing read the checked-in copy.
  - It had drifted unwatched, and had every fact wrong:
    - `License: GPL-3.0-only` (sipnab is `MIT OR Apache-2.0`),
    - `BuildRequires: cargo >= 1.92` (MSRV is 1.97),
    - `%license LICENSE` (no such file; there are LICENSE-MIT and
      LICENSE-APACHE),
    - and a build-from-source recipe the real builder does not use.
  - It looked authoritative enough for a distro packager to adopt verbatim.
  - That would have shipped sipnab under the wrong license.
  - Deleted rather than repaired.
  - A second spec is what allowed the drift.

### Changed
- **`docs/README.md` is now grouped by what the reader is trying to do**
  - The groups follow the four [Diátaxis](https://diataxis.fr/) modes:
    - tutorials,
    - how-to guides,
    - reference,
    - explanation.
  - A compass table at the top says which to pick.
  - Deliberately a regrouping of the existing index, not a folder
    restructure.
    - Diátaxis itself advises against big-bang reorganisation.
    - Every page kept its path.
    - So no link anywhere in the repo, the site, or the wiki moved.

- **Packaging moved out of `contrib/` into `packaging/`.**
  - `contrib/` says "community-contributed, unsupported".
  - What lived there was:
    - the `.deb`, `.rpm`, and Homebrew builders that `release.yml` runs on
      every tag,
    - plus the systemd unit both packages install.
  - `packaging/` now holds those four.
  - `contrib/` keeps what the name actually describes:
    - fail2ban,
    - Grafana,
    - Prometheus,
    - the observability stack,
    - and `sipnabrc.example`.
  - Both directories gained a README stating which is which.

  - `packaging_scripts_reference_existing_paths` guards it.
  - The builders name repo paths as bare shell literals
    (`readlink -f packaging/sipnab.service`).
  - `build-rpm.sh` and `update-formula.sh` only run on a release tag.
  - So a stale path would have surfaced mid-publish.
  - The test asserts every such literal resolves, on every push.

- **`install.sh` moved to `scripts/install-from-source.sh`.**
  - The repo had two files named `install.sh` with unrelated jobs:
    - This one builds the working tree.
    - `website/static/install.sh` is the end-user one-liner served at
      sipnab.com. It downloads a prebuilt binary and compiles nothing.
  - Only the latter had tests, CI, and documentation.
  - So the name was going to the wrong file.
  - The source wrapper is now named for what it does.
  - It is documented under *Building from Source* in `docs/install.md` and the
    site's build page.

## [0.5.54] - 2026-07-27

### Added
- **`--dialog-track` is back, and this time it does something.**
  - It groups messages by one of two keys:
    - `call-id` (default, one unit per dialog),
    - or `branch` (one unit per SIP transaction).
  - It is for captures where a single Call-ID is reused across many
    transactions.
    - Examples: load generators, proxies under test.

  - The version removed in 0.5.52 was declared in `src/cli.rs` and read
    nowhere.
  - So every value, including invented ones, produced identical output and
    exit 0.
  - This one is wired through:
    - the single-core store,
    - the TUI store,
    - and the `--cores` parallel config.
  - The modes *disagreeing* proves it.
    - The capture is `sipp-branch-scenario.pcapng` (one Call-ID, many
      transactions).
    - `call-id` reports 1,334 units.
    - `branch` reports 3,907.
    - The results are identical under `--cores 4`.

  - An unknown method is now **rejected** (`exit 2`, naming the value).
  - It no longer silently selects the default.

  - **`branch` counts transactions, not calls.**
    - RFC 3261 gives the ACK to a 2xx a new branch ([section 17.1.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.3)).
    - It gives the BYE another.
    - So one ordinary call appears as three units.
  - That is the transaction view working as intended.
  - A test asserts it, rather than leaving it to be discovered.
  - It means `--limit` counts transactions in this mode.
  - Design notes and the rejected alternatives are in
    `docs/design/dialog-tracking-modes.md`.

  - A Call-ID still resolves to a dialog in `branch` mode.
  - These all look up by Call-ID:
    - `--call-report`,
    - the REST API,
    - the MCP tools,
    - the TUI,
    - and the WASM analyzer.
  - `DialogStore::get` returns the first matching unit.
  - So none of them changed behavior.
  - `get_by_key` addresses one specific transaction.

  - The default path still allocates no per-message key.
    - `call-id` mode keeps the original borrowed lookup.
    - Only `branch` composes an owned key.

## [0.5.53] - 2026-07-27

### Fixed
- **Output that could not be written is no longer reported as success.**
  - Three paths disagreed about what a full disk means.
  - `src/app/batch.rs` already carried a comment naming the problem: *"an
    ENOSPC at end of capture would truncate the file silently with exit code
    0"*.
  - The detection half had been fixed.
  - The exit code in that very sentence had not.

  | path | before | after |
  |---|---|---|
  | `-O` pcap | error logged, exit 0 | error logged, **exit 1** |
  | `--json` | silent, exit 0 | error logged, **exit 1** |
  | `--report` | **panic**, exit 101 | error logged, **exit 1** |

  - A closed pipe is unchanged, and still succeeds.
    - `sipnab --json \| head` is a reader that stopped caring, not data loss.
  - `BatchSink` now keeps the first non-`BrokenPipe` error.
  - It no longer swallows every error alike.
  - Its doc always said the intent was broken pipes.
  - But the code did not distinguish.

  - The inconsistency was visible in one screen:
    - Failing to *open* the output called `exit(1)`.
    - Failing to *write* it fell through to success.
- **`--call-report` with an unknown Call-ID exited 0 on the `--cores` path.**
  - `generate_reports` returns `false` for exactly this.
  - Its doc says the caller exits non-zero, so "scripts must be able to trust
    the exit code".
  - But two of the three callers discarded the value.
  - Both now honor it.
- The fuzz workspace is scanned and updated.
  - `fuzz/Cargo.lock` sits outside the root workspace.
  - So `cargo audit`, `cargo deny` and Dependabot all missed it.
  - It held 194 packages, drifted 39 crates behind the root.
  - Adding the scan immediately found RUSTSEC-2026-0190 (`anyhow`, unsound).
  - That was present only there.
  - Dependabot now covers `/fuzz` and the Docker base images.
- The pre-commit hook no longer re-implements the docs version-marker rule in
  shell.
  - The two copies had diverged.
  - The shell one rejected a correct release commit.
  - The Rust test it duplicated runs in the hook *and* in CI.

## [0.5.52] - 2026-07-27

### Removed
- **`--dialog-track` is gone. It never did anything.**
  - `dialog_track` was declared in `src/cli.rs` and read nowhere else in the
    codebase.
  - So these all produced byte-identical output on an 8989-packet capture, and
    all exited 0:
    - `--dialog-track call-id`,
    - `--dialog-track branch`,
    - and `--dialog-track
      telepathy`.
  - Meanwhile `--help` advertised "Track dialogs using this method".

  - Anyone passing it was getting nothing.
  - They will now get a clap error.
  - That is strictly better than a silent lie.
  - Removed with:
    - its docs table rows,
    - both worked examples in the CLI reference,
    - and the test asserting its default was `None`.
  - That test passed *precisely because* the flag did nothing.

  - Dialog tracking itself is unaffected:
    - It is on by default.
    - `--no-dialog` still disables it.
    - `--limit`/`--rotate`/`--no-rotate` still govern capacity.

### Fixed
- **The flag-coverage gate could be satisfied by a comment.**
  - It counted a flag as tested if `--name` appeared anywhere under `tests/`.
  - So prose counted as coverage.
  - A comment written while wiring an unrelated gate silently "covered" three
    flags at once.
  - Rust comments are now stripped before the text counts.
  - String literals are not.
    - A `--flag` in a string is nearly always an argument being passed to the
      binary.

  - The ratchet had read 106 of 143 flags covered.
  - The honest figure was 101.
  - Four of the five gaps now have real behavior tests:
    - `--rotate`,
    - `--duration`,
    - `--strip-secrets`,
    - and `--hep-parse`.
  - The fifth was `--dialog-track`, removed above.

- **The release ran a `strip` that had never worked on cross-compiled
  targets.**
  - It sat behind `|| true`.
  - So nothing was visible either way.
  - On the cross-compiled targets, the host's GNU strip cannot even read the
    output (`Unable to recognize the format of the input file`).
  - It had failed on every release for the project's history.
  - On native targets it was a no-op.
    - `[profile.release] strip = true` had already stripped the binary at link
      time.
  - It looked like the thing doing the stripping, while doing nothing at all.

  - Removed, and replaced with a check that the property actually holds.
  - `readelf -S` must find no `.symtab`.
  - readelf reads cross-architecture ELF.
  - So it can verify what strip could not even open.
  - This would fail loudly if the profile setting that does the real work were
    ever removed.

### Added
- A dependency-free pcap/pcapng builder for tests
  (`tests/support/pcap_build.rs`).
  - The `pcap` crate is an optional *main* dependency.
  - Integration tests cannot reach it.
  - That is why flags needing crafted traffic stayed untested.
  - The builder can emit a Decryption Secrets Block.
  - So `--strip-secrets`, whose entire job is removing them, finally has
    something to be tested against.

## [0.5.51] - 2026-07-27

No shipped-code changes.

- This release was cut to prove that the release's attestation check now
  records what it verified.
- That can only be observed by cutting a release.

### Fixed
- **The attestation check passed without evidence.**
  - 0.5.50 ran it successfully.
  - The job log contained the echoed command and nothing else.
  - `gh attestation verify` prints its summary only on a TTY.
  - So on a runner, a passing verification is completely silent.
  - That left the step resting on an exit code.
  - An exit code cannot distinguish a real verification from a command that
    silently did nothing.
  - That is the same "trust the tick" evidence the step was added to stop
    accepting, reintroduced one layer down.

  - The log now shows what was checked:
    - the signing issuer,
    - the source repository,
    - and the commit sha.
  - The verification exit code remains the gate.
  - The rendering is deliberately incapable of failing the release.
    - A wrong `jq` path turning a good release red is how a step earns
      distrust and gets removed.
- **Coverage no longer fails intermittently on a corrupt profile.**
  - A process killed by a signal never flushes its coverage profile.
  - That leaves a truncated `.profraw`.
  - It fails `llvm-profdata merge` for the whole job.
  - Three suites kill the binary they spawn:
    - `crash_test` (SIGABRT via `core = true`),
    - `hep_test` (`Child::kill()`, uncatchable),
    - and `parse_path_test` (SIGKILL on timeout, so it corrupted only on slow
      runs).
  - Their children's `LLVM_PROFILE_FILE` now points outside the collection
    directory.
  - Two other fixes were rejected:
    - retrying the job,
    - or deleting corrupt files before the report.
  - Both keep the signal and discard the meaning.

## [0.5.50] - 2026-07-27

No shipped-code changes.

- This release exists to exercise two new release-time gates.
- By their nature, they cannot be tested except by cutting a release.

### Added
- **The release now refuses to build if the tag disagrees with
  `Cargo.toml`.**
  - These all derive from `${GITHUB_REF_NAME#v}`:
    - artifact filenames,
    - the `.deb` `Version:`,
    - the `.rpm` version,
    - and the Homebrew formula.
  - The version the binary reports comes from `Cargo.toml`.
  - Nothing compared them.
  - So tagging `v0.6.0` without bumping the crate would ship packages labeled
    0.6.0, containing a binary reporting 0.5.49.
  - They would go into package managers, checksummed and attested, with every
    badge green.
  - Each half is internally consistent.
  - A `preflight` job now blocks the build on a mismatch.
- **The release verifies its own attestation before publishing.**
  - Attestation was previously "gated" by a test.
  - The test asserted that the string `actions/attest-build-provenance@`
    appears in `release.yml`.
  - That is true whether or not the result is usable.
  - `release.yml` now runs the exact command the install docs give downloaders
    (`gh attestation verify`) against a real artifact.
  - So these fail the release, instead of reaching a user:
    - a changed subject path,
    - a digest mismatch,
    - or a permissions change.

### Fixed
- **The TUI end-to-end suite had never run on macOS, and was enforced
  nowhere.**
  - Its 11 tests drive the real TUI through a tmux PTY.
  - They are the only coverage that exercises a terminal.
  - They are `#[ignore]` by default.
  - So every plain `cargo test` skips them:
    - locally,
    - in the pre-commit hook,
    - in CI's `Test` step,
    - and under coverage.
  - The one step that ran them carried `continue-on-error: true`.
  - That discarded the result.

  - Removing that revealed what it had hidden:
    - `Install system deps` is Linux-only.
    - macOS runners have no tmux.
    - All 11 tests were failing on **every** macOS run with
      `failed to run tmux (is it installed?)`.
  - sipnab ships two macOS targets, and had no terminal-level coverage of
    either.
  - tmux is now installed on macOS.
  - The suite gates on both platforms.

  - It is worth recording how well this hid.
  - `continue-on-error` rewrites a step's `conclusion` to `success`.
  - It leaves the true result in `outcome`.
  - The REST API does not expose that field on step objects.
  - Querying step conclusions is the obvious way to check.
  - It returns `success` for a step that failed.
  - Only the job logs show the truth.
- The fuzz-target count and the enumerated target list are gated against
  `fuzz/fuzz_targets/`.
  - They appear in `docs/fault-model.md` and `docs/architecture.md`.
  - Before, a new target left the security-facing page describing a smaller
    fuzz surface than the tree actually has.

## [0.5.49] - 2026-07-27

### Fixed
- **`fuzz/Cargo.lock` shipped stale in 0.5.48.**
  - It pins sipnab's own version.
  - The fuzz workspace is separate.
  - So a hand-edited bump updates `Cargo.toml`, `website/config.toml` and the
    man page, each of which is gated.
  - It leaves this one behind.
  - 0.5.48 published with the lockfile still naming 0.5.47.
  - No hook, workflow or test looked at the file.
  - We noticed it only because a stray `cargo` invocation regenerated it, and
    left the change in the working tree.
  - Now gated, with the fix command in the failure message.

## [0.5.48] - 2026-07-27

No shipped-code changes.

- This release is the benchmark and documentation work below.
- The binaries are functionally identical to 0.5.47.
- That release is also the artifact every number
 on the benchmarks page is measured
  against.

### Added
- **voipmonitor is back in the comparison, built in a container.**
  - It is not packaged for the reference host.
  - A host install pulls in a database service.
  - So `bench/voipmonitor.Dockerfile` builds it from source (2026.07.1).
  - `bench/compare.sh` picks it up via `VM_IMAGE`.
  - Container startup is ~0.8 s. That is longer than sipnab's entire run on
    this corpus.
  - So the timing loop runs *inside* one container.
  - Timing `docker run` would have fabricated a several-fold sipnab win out of
    the measurement apparatus.
  - The config disables spooling, not analysis.
  - We verified that rather than assuming it.
    - We re-ran with `savesip`/`savertp` on.
    - We read the output back with sipnab.
    - It held one SIP and one RTP capture per call, both directions, 50 packets
      each way.
- **The benchmark harness is published, so "reproducible" is finally true.**
  - `bench/carrier.py`, `bench/scaling.sh` and `bench/compare.sh` are the
    corpus generator and timing harness.
  - The benchmarks page has cited them since 0.5.18.
  - Meanwhile they lived in an unpublished repository.
  - The page claimed "Every number here is reproducible — the host, corpus,
    tool versions, and exact commands are listed so you can re-run it" and
    "the corpus parameters and the exact commands above are the full
    recipe".
  - In fact nobody could re-run a single number.
  - That included the reference host the methodology names.
  - The generator was rewritten from the documented corpus parameters.
  - It reproduces every one exactly:
    - 535,000 packets,
    - 35,000 SIP,
    - 500,000 RTP,
    - 93.5% RTP,
    - 100 Call-IDs,
    - 200 streams.
  - It is gated at 1/100 scale.
  - So the page cannot describe a corpus the generator stopped producing.

### Changed
- **Benchmarks re-measured on the 0.5.47 release artifact**, checksum-verified,
  on an idle host.
  - 1.06M / 2.32M / 2.03M / 1.89M pkts/s at 1 / 2 / 4 / 8 cores.
  - Homepage tiles now quote 2.32M pkts/s, and 11.0× the terminal viewer.
  - Both trace to a row on the page they link to.
  - Both are gated against it.
- **The "packet path is unchanged since 0.5.18" claim is now a measurement.**
  - Twenty-nine releases carried it on judgement.
  - Meanwhile a gate mechanically advanced the version number in the sentence.
  - A controlled A/B:
    - both release artifacts,
    - identical corpus,
    - same host,
    - same session,
    - three interleaved replicates.
  - It puts the version delta (~2%) inside the noise floor (~3.4%
    within-version spread).
  - One replicate shows 0.5.47 ahead.
  - The judgement was correct.
  - It is no longer a guess.
- The same A/B explains the gap to the pre-0.5.47 tables.
  - 0.5.18 measures 1.06M single-core on the new corpus.
  - It published 1.20M.
  - Same binary, same host.
  - The difference is the corpus, not a regression.

### Fixed
- **A gate that manufactured the appearance of freshness.**
  - Both benchmark pages had to contain "current release X.Y.Z", matching
    Cargo.toml.
  - So every release re-stamped the sentence as current.
  - Meanwhile the measurement behind it aged.
  - The marker is gone.
  - The pages now state which artifact and date produced the numbers.
  - A gate requires both doc trees to agree on it.
- **A published memory advantage that measurement does not support.**
  - The page advertised ~9.2× less RSS than voipmonitor at 20k calls.
  - Measured against voipmonitor 2026.07.1, it is **~3.2×**.
  - It is steady across the whole sweep.
  - voipmonitor's footprint is far below what this page reported for it:
    1.46 GiB, against a published 4.7 GiB.
  - Different version and corpus, so not strictly comparable.
  - But 9.2× was being published.
  - 3.2× is what measurement shows.
  - Only one of them has a recipe attached.
- **The homepage headlined a number readers could not reproduce.**
  - The tile quoted 2.32M pkts/s, the 2-core peak.
  - That is the least stable point on the curve.
    - A clean-clone rerun of the published recipe got 2.23M.
    - Replicates spanned 2.32–2.36M.
  - Both tiles now quote the four-core operating point from a single comparison
    run:
    - 2.06M pkts/s,
    - 11.1× the terminal viewer.
  - Both are gated against the page they link to.
- **The wiki published a working link to the wrong page.**
  - `build-wiki.py` resolved links by basename.
  - So every `README.md` in the repo collapsed onto whichever page
    `internals/README.md` maps to.
  - The Benchmarks page rendered
    ``[`bench/README.md`](Internals-Index)``.
  - No link checker would flag it. The target was a real page.
  - Links now resolve against the source document's directory.
  - The gate that should have caught it asserted that the string
    `CODE_LINK_RE` appeared in the script.
  - That stayed true throughout.
  - It now builds the wiki, and fails if any relative link survives into the
    output.
- `bench/compare.sh` reports voipmonitor as `MISSING` when neither a native
  binary nor `VM_IMAGE` is available.
  - It no longer silently skips it.
  - A comparison whose competitor is absent is not a comparison.

## [0.5.47] - 2026-07-27

### Added
- **Third-party notices, generated and shipped.**
  - `THIRD-PARTY-NOTICES.md` covers 373 distributed crates.
  - It also covers the two system libraries the binaries link:
    - libpcap (BSD-3-Clause),
    - and libasound (LGPL-2.1-or-later).
  - Attribution is a license obligation, not a courtesy.
  - MIT and Apache-2.0 both require the notice to travel with the binary.
  - It is generated from `cargo metadata`, and gated.
  - So it cannot go stale on the next `cargo update`.
  - It now ships in the tarballs, the `.rpm` and the `.deb`.
  - The `.deb` previously shipped **no** license files at all.
- **Every released binary is now executed before it is published.**
  - `release.yml` built eight targets.
  - It gated their glibc floor and their size.
  - It attested their provenance.
  - It shipped them without ever running one.
  - Those gates check facts *about* a binary, not that it works.
  - Each target now runs these before packaging:
    - `--version`,
    - `--help`,
    - and a real capture parse.
  - aarch64 Linux runs under `qemu-user`.
  - A timeout bounds every invocation.

  - Two targets are exercised less than the rest.
  - Both say so in the run, rather than passing quietly:
    - x86_64 macOS cannot run on an arm64 builder at all.
    - gnu binaries under emulation get `--version` and `--help`, but not the
      capture parse.
  - The reason for the second:
    - Reading a capture drops privileges.
    - `getpwnam()` sends glibc through NSS.
    - NSS `dlopen`s `libnss_files.so`.
    - `dlopen` under `qemu-user` deadlocks.
    - The first version of this step hung for 37 minutes on exactly that,
      before being canceled by hand.
  - The static musl aarch64 binary completes the same parse under the same
    emulator.
    - It resolves users without NSS.
  - So it is a limit of emulating glibc, not a property of the shipped binary.
- **The Docker image is run before it is pushed.**
  - `docker.yml` went from build straight to push to sigstore attestation,
    without ever invoking the image.
  - So a broken runtime layer would ship attested.
  - It is now built locally, exercised, and only then published.

### Fixed
- **The build docs told Alpine users to build something that cannot work.**
  - "Most users (interactive analysis): `cargo build --release` -- default
    features (`native` + `tui` + `audio`) give you interactive TUI, CLI mode,
    and audio playback of captured RTP" is false on musl.
    - The plugin is loaded with `dlopen`.
    - Static musl has no dynamic loader.
    - The binary happily reports `audio` in `--version`.
    - Yet playback can never succeed.
  - Both doc trees now state the constraint.
  - They give the two verified Alpine recipes:
    - static without audio,
    - or dynamically linked with `alsa-lib` for audio.
  - `release.yml`'s own comment called this "impractical".
  - It is impossible.
  - Saying "impractical" invited someone to try.

- **The benchmarks had never run in CI.**
  - Four criterion suites live in `benches/`: parser, pipeline, store,
    tui_derived.
  - The only reference to them in any workflow was clippy's `--all-targets`
    lint pass.
  - A benchmark that panicked, or stopped compiling against a changed API,
    would have sat broken indefinitely.
  - A `Benchmarks (execute)` job now runs all four.
  - It is named for what it does.
    - It proves the suites still execute.
    - It does not prove that performance has held.
    - criterion's baselines live in `target/criterion`.
    - They do not survive a cache miss.
- **Coverage was measured and never enforced.**
  - `quality.yml`:
    - collected it,
    - summarized it,
    - uploaded HTML,
    - and pushed to Codecov with `fail_ci_if_error: false`.
  - Nothing asserted a minimum.
  - So it could decline release after release, with every run green.
  - Now gated at `--fail-under-lines 92`.
  - That comes from the real figure in CI's own coverage artifact:
    - lines 92.85%,
    - functions 94.29%,
    - regions 93.15%.
  - So it ratchets rather than blocks.
- **`benches/BASELINES.md` read as current and was not.**
  - Its newest entry predates the 1.97.1 toolchain pin.
  - Nothing re-verifies it.
  - No job compares against it.
  - It now says so.
  - It also says that entries must never be edited.
    - A baseline's value is recording what was actually measured.

### Verified
- The full suite passes on Alpine/musl.
  - 3010 tests, 0 failures, 55 binaries including doctests.
  - That matches the glibc host exactly.
  - This is the first time musl has been tested at all.
- The `.deb` now provably carries its license files.
  - `test-build-deb.sh` asserts `LICENSE-MIT`, `LICENSE-APACHE` and
    `THIRD-PARTY-NOTICES.md` are inside the built package.
  - It does not merely check that the build succeeded.
  - Those are different claims.
  - Only the second one was ever checked.

## [0.5.46] - 2026-07-27

### Fixed
- **The diagram viewer assigned mermaid's output to `innerHTML`** (CodeQL
  `js/xss-through-dom`, high).
  - The page reads diagram source with `textContent`.
  - The rendered SVG went back in through an HTML sink.
  - The code carried a comment arguing this was safe:
    - The source is authored in this repository.
    - No visitor input reaches it.
    - mermaid runs under `securityLevel: "strict"`.
  - Each of those is true today. None is enforced.
  - The argument stops holding the moment a diagram is rendered from anything a
    visitor typed.
  - The viewer now calls `mermaid.run()` to render in place.
  - It moves the resulting `<svg>` node with `appendChild`.
  - So no string crosses back through a markup parser in this file at all.
  - Sanitizing stays mermaid's own DOMPurify, under
    `securityLevel: "strict"`.

  - Two earlier attempts are worth recording.
  - Both looked like fixes, and neither was:
    - Replacing `innerHTML` with `DOMParser` moved the sink, instead of
      removing it.
      - `parseFromString` interprets markup, whatever MIME type it is handed.
      - An inert parse only defers the problem.
      - `importNode` makes any surviving handler attribute live.
    - Hand-rolling a scrubber on top then introduced a *new* high-severity
      finding of its own (`js/incomplete-url-scheme-check`).
      - It was a scheme denylist that missed `vbscript:`.
  - The recurring error was marshaling markup by hand.
  - The fix was to stop.
  - All 17 diagrams were verified rendering afterwards, with drag, zoom and
    collapse intact.

## [0.5.45] - 2026-07-27

### Fixed
- **The wasm32 build was broken, and the CI job meant to catch it compiled for
  the wrong target.**
  - `.cargo/config.toml` sets `--cfg getrandom_backend="wasm_js"` for
    `wasm32-unknown-unknown`.
  - rustflags are per-target.
  - So that cfg reaches every `getrandom` in the graph.
  - Any 0.3+ line seeing it without the matching feature refuses to compile.
  - `Cargo.toml` enabled `wasm_js` on 0.4 only.
    - That sat beneath a comment correctly naming ahash and the 0.3 line.
  - So the fix never applied to the version ahash actually resolves.
  - `cargo check --target wasm32-unknown-unknown --lib` failed.
  - CI's wasm job ran `cargo check --features wasm --lib` with no `--target`.
  - That compiled for the host.
  - There the `cfg(target_arch = "wasm32")` dependency block is inert.
  - It proved the feature builds for Linux, and nothing about wasm.
  - The job now targets wasm32.
  - A static gate checks every getrandom major line in the lockfile.
- **The glibc floor was still wrong in doc prose after the constants were
  fixed.**
  - `build.md` went on telling readers "requires glibc >= 2.39", under a green
    gate.
  - The gate compared only the two constants and `release.yml`.
  - Both install pages also described the 2.39 installer cutover as
    deliberate.
  - It now matches the enforced 2.36.
  - The floor gate reads doc prose as well.
  - A floor stated in a sentence is what a reader acts on.

- **The site and the installer published a glibc floor five minor versions
  above the real one.**
  - `release.yml` moved the gnu builds into `rust:1-bookworm`.
  - It enforces a 2.36 floor.
  - `website/config.toml` and `website/static/install.sh` both went on saying
    2.39.
  - The installer compares the host's glibc against that number.
  - So every Debian 12 machine was handed the static musl build.
    - The installer's own message notes that build has no TUI audio.
  - It should have got the gnu build, which it can run.
  - Verified against the released v0.5.44 artifacts.
    - Both the x86_64 and aarch64 gnu binaries need only GLIBC_2.34.
  - The installer's own test suite had asserted the wrong behavior
    (`glibc 2.36 → musl`).
  - So it passed for the same reason the bug existed.
- **The homepage understated the binary by 87%.**
  - The stat tile and the build docs said 5 MB.
  - The shipped stripped musl binary is 9.34 MB.
  - The tile's gate compared `data-count` to the tile's own fallback text.
  - So it never looked at a binary.
  - The claim is now a 10 MB ceiling.
  - It is single-sourced from `website/config.toml`.
  - `release.yml` enforces it against the real artifact.

### Changed
- **`getrandom` 0.4.2 → 0.4.3** (Dependabot, cargo-minor-patch group).
  - It drops 15 build dependencies (`wit-bindgen`, `wasmparser`, `wasip3` and
    friends).
  - −172 lines of lockfile.

### Added
- **Four gates for claims nothing was measuring.**
  - The glibc floor across `release.yml`, the site config and the installer.
  - The binary-size ceiling across:
    - the config,
    - the homepage,
    - both doc trees,
    - and the release workflow.
  - Every Rust toolchain pin across:
    - six workflow steps,
    - the Dockerfile,
    - and both `rust-version` fields.
  - Every target `install.sh` can request, against the release matrix.
    - So a renamed target cannot 404 on a user's machine.
  - We verified each by planting the original defect and watching it fail.

## [0.5.44] - 2026-07-26

### Added
- **The developer documentation is now published on the website**, not only
  to the GitHub wiki.
  - `docs/internals/` stays the single source of truth.
  - `scripts/build-site-internals.py` renders it into
    `website/content/docs/internals/`.
  - That output is committed, so the site still builds with Zola alone.
  - The Docs dropdown and the docs sidebar carry all ten pages.
  - Their absence from the dropdown is what surfaced this.
- **A mermaid viewer we control.**
  - The wiki renders these diagrams with GitHub's viewer.
  - That viewer pins its controls to the bottom-right corner, *over the diagram
    text*.
  - There is no way to move or hide them.
  - The site now renders the same diagrams with a vendored mermaid bundle.
  - It adds a control box that can be collapsed and dragged anywhere in the
    figure.
  - Position and collapsed state persist across pages and reloads.
  - Pan with a drag.
  - Zoom with the buttons or Ctrl/⌘+wheel.
  - A bare wheel still scrolls the page.
    - So a diagram never traps the reader's scroll.
  - The 3.4 MB bundle loads only on pages whose frontmatter declares
    `has_diagrams`.
  - The generator sets that flag from the content itself.
- **`--group-by <FIELD>` is implemented.**
  - It was documented and parsed into `Cli::group_by`.
  - It was **never read**.
  - So any value, including a typo, was accepted and produced ungrouped output.
  - It now groups batch output, so messages sharing a field value are emitted
    contiguously.
  - The field is one of `call-id`, `from`, `to`, `method`, `src`, `dst`.

  - Messages are reordered, not reformatted.
  - So `--json` stays one valid object per line, with no schema change.
  - The grouping *is* the contiguity.
  - Human-readable output gains a `-- field value --` header per group.
  - An unknown field is now rejected at startup, with the accepted list.
  - The flag requires `-N`/`--no-tui`, like every other output flag.

  - Grouping cannot stream.
    - The last packet may belong to the first group.
    - So it buffers until the capture ends.
  - That buffer is keyed on attacker-supplied data (`Call-ID`, `From`).
  - So it is bounded like every other such map in the tree (invariant "Every
    attacker-keyed map has a bound and a stated eviction policy"):
    - 10,000 groups,
    - and 200,000 messages.
  - It warns that output is incomplete, rather than silently truncating.

### Fixed
- **Pre-commit gate 6 never ran.**
  - `grep -rn "TODO\|FIXME" src/ -g '*.rs'` uses `-g`.
  - That is a ripgrep/ugrep flag.
  - Under GNU grep it is an invalid option.
  - The error went to `2>/dev/null`.
  - The count came back `0` unconditionally.
  - So the no-TODO-stubs gate silently passed on any machine whose `grep` was
    GNU grep.
  - It now uses `--include`, which both accept.
  - Verified under GNU grep 3.11 and ugrep 7.5.0.
  - Also verified with a planted `TODO`, to confirm it has teeth.
- **The Filter DSL has 31 fields, not 30**
  - Both troubleshooting pages had it wrong.
  - Meanwhile `filter-dsl.md` said 31.
- **`--on-quality-exec` passes `SIPNAB_STREAM_JSON`, not `SIPNAB_JSON`**
  - Both output-format pages named the wrong variable.
  - So a hook written from the docs would have read an unset one.
- **A four-agent audit fixed 48 factual disagreements between the two doc trees
  and 15 wrong claims in the developer docs.**
  - User-facing highlights:
    - The site said the `-gnu` build needs glibc 2.39. The enforced floor is
      2.36.
    - Its tarball install command could not work, since releases tar a staging
      directory.
    - `--keylog` was said to decrypt SRTP. That needs `--dtls-keylog` or
      `--srtp-keys`.
    - `--alert-exec` examples used `%type%`/`%source_ip%` placeholders that do
      not exist.
    - `--kill-scanner` was said to answer 403. It defaults to 200.
    - The Call Flow pane-resize keys were documented with both the key and the
      pane inverted.
    - `/metrics` on the REST server was called optionally authenticated.
      It shares the guarded router.
    - Two REST client samples read fields (`messages`, `diagnosis.summary`)
      the API does not emit.
  - In the developer docs:
    - Two pages claimed `process_packet()` was the only lock-taking applier.
    - A third correctly documented `run_pcap_load()` as a second writer.
- The stale "verified against a real build (`sipnab 0.5.20 features: native,tui,audio,tls,hep,api,mcp,mcp-http`)" claim in both
  MCP walkthroughs.
  - The version-marker gate's regex requires a `(` after the version.
  - So a bare `sipnab 0.5.20 features:` line slipped through.
  - It sat stale for 23 releases.
  - The remaining mention is now explicitly historical.
- **Two link gates silently skipped every subdirectory link.**
  - The patterns for `@/docs/` links in `site_journey_test` and `link_integrity_test`
    had no `/` in their character class.
  - So a link into a docs subsection did not match, and was never checked.
  - The gates reported clean, because they never looked.
  - The docs frontmatter gate had the same shape of hole.
    - It read the docs directory flat.
    - So a subsection's weights and descriptions were ungated.
  - Both now recurse.
  - Weight collisions are scoped per section, the way Zola sorts them.
- **The download page advertised the wrong release date.**
  - `release_date` in `website/config.toml` had no gate anywhere.
    - A test and the pre-commit hook both checked the version beside it
      against `Cargo.toml`.
    - Nothing checked the date next to it.
  - It had drifted two days behind the CHANGELOG.
  - It is now asserted equal to the CHANGELOG heading for the version the site
    claims to be serving.

## [0.5.42] - 2026-07-26

### Fixed
- **Hovering the GitHub icon highlighted the entire footer row.**
  - `.footer-icon:hover` applied `transform: scale(1.1)`.
  - A transform contributes to the scrollable overflow area of its ancestors.
  - `.footer-row` is a scroll container by design (`overflow-x: auto`,
    deliberately one line).
  - So scaling the right-most icon pushed the content past the container
    width.
  - A scrollbar spanning the whole footer flicked in on hover, and out on
    mouse-out.
  - Hover now changes color only.
  - The single-row layout is unchanged.
  - So the `flex-wrap: nowrap` contract pinned by `site_journey_test` still
    holds.
- The footer GitHub link was missing the `target="_blank" rel="noopener"`.
  - Its Patreon and GitHub Sponsors siblings carry it.
- **The transport match in `parse_packet()` is exhaustive again.**
  - 0.5.41 handled etherparse 0.21's new `TransportSlice::Igmp` with a `_`
    catch-all.
  - That silenced the compile error.
  - But it gave up the guarantee that a future etherparse transport gets
    reviewed.
  - `TransportSlice` is not `#[non_exhaustive]`.
  - So IGMP is now matched explicitly, and the wildcard is gone.
  - When etherparse adds a transport, the build fails.
  - Someone then decides whether it can carry SIP or RTP.
  - It is no longer silently dropped.

## [0.5.41] - 2026-07-26

### Changed
- Dependency updates, covering every open Dependabot recommendation.
  - Five are semver-breaking `0.x` bumps.
  - They were applied and compiled, rather than merged on trust:
    - **base64** 0.22→0.23,
    - **getrandom** 0.3→0.4,
    - **jsonschema** 0.48→0.49,
    - **etherparse** 0.20→0.21,
    - and **serial_test** 3→4.
  - Patch/minor:
    - clap 4.6.2→4.6.3,
    - libc 0.2.186→0.2.189,
    - serde_json 1.0.150→1.0.151,
    - tokio 1.53.0→1.53.1,
    - trycmd 1.2.0→1.2.1.
  - Only etherparse required a code change (below).
  - The rest were API-compatible with sipnab's usage.
- `actions/download-artifact` in `pages.yml` bumped v4→v8.
  - That aligns it with `release.yml`, which was already on v8.

### Fixed
- **etherparse 0.21 added `TransportSlice::Igmp`**
  - That made the transport match non-exhaustive.
  - IGMP now reaches that match.
  - It is reported as "not UDP/TCP" (`CaptureError::NoTransport`).
  - It is not folded into the ICMP arm. That would have mislabeled it.
  - The arm is now a catch-all.
    - So a future etherparse variant does not break the build.
  - sipnab's own SCTP handling runs earlier (IP protocol 132).
    - So it is unaffected.
  - A new test pins it. The test fails if IGMP is reported as ICMP.

## [0.5.40] - 2026-07-25

### Removed
- **BREAKING: the legacy `s1` bearer-token format is no longer accepted.**
  - 0.5.39 introduced audience-bound `s2` tokens.
  - It continued to verify `s1` tokens, so pre-existing ones kept working.
  - `s1` carries no `aud`.
  - So every such token authenticated against *both* the REST API and HTTP
    MCP.
  - That left the audience binding best-effort rather than absolute, for as
    long as any `s1` token remained alive.
  - It is now rejected outright.

  - **Impact:**
    - Any `s1` token still in circulation returns `401`.
    - Re-mint with `--mint-token`.
    - The default TTL is one hour. So most callers will already have rotated.
    - Long-TTL tokens minted before 0.5.39 are the ones to check.
    - Static `--api-key` / `--mcp-token` secrets are unaffected.

  - A side effect is worth knowing.
    - A static secret shaped like `s1.x.y` used to be claimed by the
      signed-token path. It always failed.
    - It is now treated as an ordinary opaque secret, and works.
    - The caveat still applies to `s2.x.y`.

### Security
- The audience check is now unconditional.
  - There is no accepted token version that reaches a surface without one.

## [0.5.39] - 2026-07-25

### Security
- **Bearer tokens are now bound to the surface they were minted for.**
  - Signed tokens gain an `aud` claim (`api` or `mcp`), and a new `s2` version
    prefix.
  - The HTTP MCP endpoint rejects a token minted from `--api-signing-key`.
  - The reverse holds too.
  - This holds **even when both surfaces are configured with the same signing
    key**
    - That is an easy misconfiguration.
    - The two read separate flags and separate environment variables.
    - It previously granted cross-surface access silently.
  - The version prefix is part of the signed input.
  - So an `s2` token cannot be rewritten as `s1` to shed its binding.

  - Legacy `s1` tokens carry no audience.
  - Either surface still accepts them.
  - So tokens minted before this change keep working until they expire.
  - sipnab never mints them any more.
  - Accepting one logs a one-time deprecation warning.
  - `s1` acceptance will be removed in a future release.
  - Static `--api-key` / `--mcp-token` secrets are unaffected, and remain
    audience-less.

## [0.5.38] - 2026-07-25

- Documentation, plus one `--version` reporting fix.
- No packet-path or API behavior changes.

### Added
- **Developer documentation** (`docs/internals/`, P5):
  - a developer index with a reading order,
  - a live-vs-archaeological map of the root-level design corpus,
  - and a glossary (D1–D21/D22, WS0–WS8, P0–P5, SN-01/02/03),
  - a subsystem guide tracing one packet from wire to screen across all four
    packet paths,
  - ten invariants, each naming what enforces it,
  - the test tiers and gate roster,
  - six contributor walkthroughs,
  - build/CI/release:
    - the eleven features and their real implications,
    - the eight workflows,
    - what `ci-success` actually requires,
    - the 1.97.1 toolchain pins,
    - the release matrix,
  - and a SIP/RTP domain primer.
  - Seventeen sequence diagrams across the set.
- `tests/dev_docs_drift_test.rs`: nine assertions holding those pages to the
  code.
  - Cited paths must exist.
  - `()`-suffixed symbols must resolve to a definition.
  - Links must be relative.
  - Every page must be registered for wiki publication.
  - The diagram conventions are enforced.
- `.githooks/pre-commit` gate 8: an advisory notice.
  - It fires when a commit stages a file the developer docs cite, without
    touching `docs/internals/`.
  - It prints `REVIEW` and returns zero.
  - It can never block a commit.
  - `scripts/test-pre-commit.sh` now pins that.
- `scripts/build-wiki.py` rewrites relative code links to blob URLs.
  - So a `../../src/pipeline.rs` link no longer reaches the flat wiki dead.

### Changed
- Rewrote the `/docs/` overview page. It covers:
  - what sipnab is,
  - who it is for,
  - a capability tour,
  - a quick start,
  - and an explicit table of what each build variant actually includes.
  - Every flag and capability claim was verified against the built binary.
  - The page is now in the flag-drift corpus, so it stays that way.
- `docs/architecture.md` and `CONTRIBUTING.md` delegate into the developer
  docs, rather than duplicating them.
  - `CONTRIBUTING.md`'s Git Hooks section was wrong:
    - It described the pre-push clippy gate as a "soft warning". It is a hard
      gate.
    - It omitted the rustdoc and fuzz gates.
    - It implied `SKIP_FMT_HOOK` skipped only formatting.
    - It never mentioned the pre-commit hook at all.
- **The website's API page now documents every authentication method.**
  - It had described only the static `--api-key`.
  - It never mentioned:
    - signed bearer tokens,
    - minting,
    - TTLs,
    - signing-key rotation,
    - or revocation.
  - Meanwhile the in-repo `docs/rest-api.md` documented both.
  - It linked to `docs/auth.md`, which has no website counterpart.
  - So a website reader saw the weakest option as the only option.
  - The section now also covers:
    - the Bearer-only rule,
    - what happens when no credential is configured,
    - the non-loopback startup refusal,
    - the 503-before-401 rate-limit ordering,
    - and the two different metrics auth schemes.
  - `website/content/docs/mcp.md` gained the same treatment for
    `--mcp-signing-key`.
    - That flag appeared nowhere on the site.

### Fixed
- **`--version` never reported the `metrics` feature.**
  - `compiled_features()` omitted it.
  - So a `--features full` binary printed
    `features: native,tui,audio,tls,hep,api,mcp,mcp-http`.
  - Meanwhile the Prometheus listener was compiled in.
  - The install docs call `--version` "the fastest way to confirm a build was
    produced with the feature set you expected".
  - So it was answering that question wrongly.
  - Found while fact-checking the `/docs/` overview page.
  - The sample outputs in the install and MCP-walkthrough pages are updated to
    match.
- **A startup error named a flag that does not exist.**
  - The REST API's non-loopback refusal told operators to change
    `--api-bind`.
  - The flag is `--api <ADDR>`.
  - That message fires exactly when someone is correcting a security
    misconfiguration.
  - So it pointed them at nothing.
- **Both theme guides said `status_bg` was "not configurable"**
  - `tui::theme::apply_color` applies it from config.
  - A dedicated test asserts it round-trips.
  - Anyone wanting to restyle the status bar was told it was impossible.
  - It is now a documented slot in both doc trees.
  - The two config references also disagreed on the slot count (11 vs 10).
  - `ThemeConfig` has 12 fields: 11 semantic, plus the `highlight` alias.
  - A new drift test derives both the slot list and the count from the struct.
  - So neither can drift again.
- **musl and `-noaudio` release builds shipped without the Prometheus
  endpoint.**
  - `release.yml` built them from a feature set its own comment described as
    "full minus audio".
  - That set also dropped `metrics`.
  - Meanwhile the install pages told readers the `-noaudio` variant differs
    *only* in live playback.
  - `metrics` is restored to that set.
  - That takes effect on the next tagged release.
- **`all_schemas_compile` could not see a schema it was not told about.**
  - It iterated four hardcoded filenames.
  - So a malformed schema added to `tests/schemas/` left the suite green.
  - It now enumerates the directory.
  - An anti-vacuity floor makes a broken path fail, rather than pass.
- `TransportProto::Sctp` was documented as a "stub for future use".
  - SCTP has been parsed since the capture path learned IP protocol 132.
- Three walkthrough checklists named gates that do not fire for the change they
  were attached to.
  - We verified this by executing each:
    - A malformed schema added to `tests/schemas/` leaves `json_schema_test`
      green. It iterates four hardcoded names.
    - A new `src/security/` module with an uncapped attacker-keyed map leaves
      `resource_bounds_test` and `security_test` green.
    - An unregistered `fuzz/fuzz_targets/*.rs` containing a compile error
      leaves `cd fuzz && cargo check` at exit 0.
  - Those steps are now marked **(unenforced)**.
  - The gap is filed as a P4 item.
- `docs/benchmarks.md` claimed "current release 0.5.19", while the crate was
  at 0.5.37.
  - The version-marker gate's corpus covered the website copy, but not the
    in-repo one.
  - Both benchmark pages and both MCP walkthroughs are now in that corpus.
- `docs/architecture.md` documented a `--jobs` flag that does not exist.
  - The flag is `--cores`.
  - `docs/architecture.md` is now in the flag-drift corpus.
- The installation docs stated a glibc floor of 2.39.
  - The floor `release.yml` enforces is 2.36.
- The README feature table omitted `metrics`, and misstated `full` and
  `native`.
- An earlier commit on this branch left `tests/link_integrity_test.rs`
  unformatted.
  - That would have failed the pre-push `cargo fmt` gate.

## [0.5.37] - 2026-07-24

### Added
- **Packet loss map** (P5.1): a new Stream Loss Map view.
  - Key `L` opens it from Stream Detail and the Quality Dashboard.
  - It shows WHERE RTP loss occurred across a stream's retained sequence
    window, as a density strip.
  - So bursty loss (a dark cluster) is distinguishable from diffuse loss
    (scattered specks) at a glance.
  - It has a summary header (loss %, burst count and pattern) and a sequence
    axis.

### Changed
- P4 test-quality tier (36 items):
  - strengthened weak/vacuous assertions into ones that fail on regression
    (each mutation-checked),
  - made flaky patterns deterministic:
    - event-based E2E waits,
    - synchronizing drop events instead of fixed sleeps,
    - poll-based token rotation,
    - serial_test for env-mutating tests,
  - fixed test hygiene:
    - tempdir guards,
    - failure-only diagnostics,
    - loud fixture-missing/wasm-absent failures,
  - and consolidated duplicated fixtures into shared tests/support modules:
    - run helpers,
    - spawn_http,
    - xorshift Rng,
    - TUI fixture builders.

### Fixed
- The new docs-drift guard for website MCP examples caught 17 invocations
  missing `-N`/`--no-tui`.
  - Copy-paste would fail.
  - Fixed.
- Restored `--api-max-conn` test coverage lost in a test refactor.
- Gated security_test's counting allocator to the `api` feature.
  - So reduced-feature CI builds compile.

## [0.5.36] - 2026-07-24

### Changed
- Standardized the whole project on **Rust 1.97.1**.
  - CI had pinned 1.94.1.
  - Local dev used 1.97.1.
  - There was no rust-toolchain.toml to force agreement.
  - So a clippy lint failed CI while passing locally.
    - The lint was manual_is_multiple_of, warn-by-default in 1.94.1 only.
  - Bumped every pin:
    - CI workflows,
    - the Cargo.toml/sub-crate MSRV,
    - the Dockerfiles (rust:1.97-slim-trixie),
    - and the "Rust 1.97+" claims in the README, CONTRIBUTING, docs, and
      download page.
  - So local `cargo clippy` now matches CI exactly.
- P3 code-health tier (57 items):
  - dead-code removal,
  - deduplication:
    - shared bind-address parser,
    - resamplers,
    - loss-%,
    - state-display,
    - find_crlf,
    - correlated-legs/header/pipe builders,
  - naming corrections:
    - mint_token,
    - max_bytes,
    - in-flight-request semaphore,
    - ReDoS→memory-cap comment,
    - fixed-window doc,
  - API hygiene:
    - Packet::new assert,
    - checked RSA-KE bounds,
    - SrtpProfile consts,
    - injectable clocks for is_active/
      STIR iat,
  - a MediaMode enum replacing a magic string,
  - configurable theme status_bg,
  - and small edge-case fixes:
    - Delete key in manual-path/save dialogs,
    - dual-error status line,
    - crash-report partial cleanup.

### Fixed
- Flaky privilege_drop_test.
  - The two tests shared a fixed /tmp fixture path.
  - They raced under cargo's parallel test execution.
  - Each now uses a distinct per-test path.

## [0.5.35] - 2026-07-24

### Added
- Cross-packet SCTP DATA fragment reassembly (RFC 4960).
  - A SIP message split across B/middle/E DATA chunks in separate packets is
    now reassembled.
  - It uses a bounded, fail-closed per-stream buffer.

### Changed
- P2 wave completing the tier across RTP, output, app, core, and CLI (32
  items).
  - RTP:
    - O(1) quality-history eviction,
    - retained-log-bounded burst gaps,
    - CN-spacing silence durations,
    - unified retroactive guards,
    - SRTP session-key caching + clone elimination,
    - amortized endpoint eviction,
    - case-insensitive Opus export,
    - correct NAT-mismatch media,
    - loss-guarded ptime,
    - negotiated DTMF clock,
    - AudioPlayer !Send+!Sync pin.
  - Output:
    - filtered pagination totals,
    - reg-flood CRLF sanitization,
    - UTF-8-aware wireshark boundaries,
    - RFC 7235 Authorization parsing,
    - signed sub-second deltas,
    - byte-safe truncation.
  - App/core:
    - PlanError instead of process::exit,
    - negotiated DTMF PT,
    - real tshark input,
    - pause/count fix,
    - allocation-free MCP search,
    - removed unescaped auth JSON fallback,
    - amortized rate-limiter cleanup,
    - counted dead-worker drops,
    - RFC 5761 muxed-RTCP recognition.
  - CLI:
    - corrected --help headings,
    - parse-time value validation,
    - atomic symlink-safe config writes,
    - TOCTOU-hardened crash report dir.

## [0.5.34] - 2026-07-24

### Added
- TUI HTML export is now fully self-contained (no CDN).
  - It embeds the Mermaid source in a copyable block.
  - It comes with offline render instructions and an inline Copy button.

### Changed
- P2 TUI wave (26 items):
  - display-width correctness across the call-flow ladder, arrows, and status
    lines (CJK/emoji, non-ASCII filenames),
  - narrow-terminal underflow guards,
  - an LCS message diff (a single inserted header highlights only that line),
  - wrapped-row search-match scrolling,
  - centered dashboard scroll,
  - blank save-path rejection,
  - F9 clears filter+search consistently in both views,
  - and efficiency work:
    - no per-frame view/popup clones,
    - ref-sorted merged ladder,
    - HashSet clear_calls,
    - cached wheel/flow counts,
    - visible-only cell builds,
    - single SDP parse,
    - O(n^2)->O(n) retransmit folding,
    - bounded sparklines.
  - All buffer-then-write exporters are now atomic.
    - So a failed export can't clobber a good file.
  - NDJSON uses the canonical msg_count field.
  - The call timeline is documented as an intentionally static single-screen
    view.
- Developer tooling:
  - The pre-commit hook derives the homepage test count from its single
    validated test run.
    - That fixes an intermittent partial-count false failure.
  - CI reclaims runner disk before heavy Linux builds.
    - That avoids "No space left on device".

### Fixed
- SIP: update_invite_state matches the exact `terminated` Subscription-State
  token (RFC 6665 8.4).
  - So `terminatedfoo` no longer ends a transfer.
  - It is the twin of the 0.5.33 timing.rs fix.

## [0.5.33] - 2026-07-24

### Changed
- P2 robustness/efficiency wave across the capture and SIP subsystems (39
  items).
  - Capture:
    - HEP timestamp clamping,
    - once/second nonce pruning,
    - `0`-disables rate limits,
    - `--count` counts received packets,
    - DNS-free loopback check,
    - 6in4 tunneled IPv6,
    - unknown-protocol rejection (no more silent UDP mislabel),
    - honest split backpressure metering,
    - buffered atomic writes,
    - split-borrow clone elimination in TLS decrypt,
    - zero-copy TCP framing,
    - interruptible replay sleeps,
    - unified timestamp-fallback counting,
    - post-2106 saturation,
    - and multi-capture sibling teardown.
  - SIP:
    - dialog-merge state union,
    - faster correlation scan,
    - no-rotate capacity-drop counter,
    - DSL quoted-string escapes + any-stream rtp matching +
      skip-unused-diagnosis + bytes payload matching,
    - anchored `SIP/2.0` detection,
    - visible header/
      Content-Length overflow flags,
    - pre-copy validation,
    - Request-URI trimming,
    - copy-free `regex::bytes` matcher with case-sensitive method matching,
    - 7-bit payload-type enforcement,
    - delayed-offer SDP classification,
    - folded MIME headers,
    - the [RFC 7865](https://www.rfc-editor.org/rfc/rfc7865.html) nameID `aor` attribute,
    - and an exact `terminated`-token transfer check.

## [0.5.32] - 2026-07-24

### Added
- TUI clipboard copy that works over SSH:
  - OSC 52, emitted to the controlling terminal, with a 72 KiB bound,
  - silent pbcopy/xclip belt-and-suspenders,
  - `y` yanks the displayed raw message,
  - F12 toggles mouse capture, so native drag-to-select works in any view,
  - help and keybindings docs gained a Copying-text section (including the
    Shift+drag bypass tip).
- Per-interface pcapng:
  - The writer emits one IDB per source interface:
    - mid-stream discovery,
    - per-device link types,
    - if_name,
    - self-contained split files.
  - The reader keeps a per-section interface table.
  - So every EPB decodes with its own interface's timestamp resolution and
    link type.
  - The reader skips malformed interface ids, and never default-decodes them.

### Fixed
- P1 correctness wave (15 fixes):
  - deterministic least-recently-updated eviction for the TCP/SIP leftover
    map,
  - IP-reassembled fragmented TCP datagrams re-enter the TCP reassembler, so
    spanning SIP messages frame correctly,
  - TLS 1.2 keylog entries bind to the handshake with the exact matching
    ClientHello random,
  - HEP forwarding to IPv6 collectors binds the right address family,
  - SIPp export substitutes host/port structurally, instead of digit
    string-replace,
  - Mermaid export skips RTP bars, and never silently drops RTP segments under
    lock contention,
  - the call-flow ladder gives every endpoint its true column (6-endpoint cap
    removed),
  - message-diff scroll reaches the wrapped bottom,
  - MCP tail_dialogs pages losslessly via a compound cursor,
  - DNS name caches and the resolver queue are bounded,
  - the crash hook can no longer panic on a closed stderr,
  - per-peer auto rate limits floor at 1,
  - stream-store clear() drops stale SDP correlations,
  - the wangiri threshold matches its documented minimum of 3.
- Deferred P1 completions:
  - per-connection TLS ClientHello/ServerHello pairing (bounded,
    direction-normalized),
  - and serial TCP sequence arithmetic across the 2^32 wrap, with serial-order
    buffer draining.

### Changed
- Every Rust source file now carries an SPDX license header
  (MIT OR Apache-2.0).
- LICENSE-MIT year range aligned to 2024-2026.

## [0.5.31] - 2026-07-24

### Fixed
- SIP/DSL semantics batch (six P1 correctness fixes):
  - A dialog at its per-dialog message cap that keeps receiving
    retransmissions now counts as active.
    - A dropped at-cap retransmission still advances `updated_at`.
    - So idle compaction no longer evicts a dialog under a retransmission
      flood.
  - SIPREC multipart bodies are split only on line-anchored `--boundary`
    delimiters, per [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046.html).
    - A boundary string occurring mid-line inside part content (metadata XML,
      SDP) no longer corrupts part extraction.
  - Repeated T.38 re-INVITEs (session refresh) emit `T38Switch` once, at the
    genuine audio→T.38 transition.
    - They no longer emit it on every other exchange.
    - A real return to audio and back re-emits correctly.
  - STIR/SHAKEN PASSporTs retain every `dest.tn` entry.
    - They also retain the previously-unparsed `dest.uri` array
      ([RFC 8225 section 5.2.1](https://www.rfc-editor.org/rfc/rfc8225.html#section-5.2.1)).
    - Before, they kept only the first TN.
  - Filter-DSL numeric equality (`==`/`!=`) uses a domain-grounded tolerance.
    - The tolerance is 5e-4, half the finest millisecond-derived step.
    - It replaces `f64::EPSILON`, which was effectively exact-match for values
      ≥ 2.
    - `duration == 5` now matches computed durations.
  - `src.port`/`dst.port` in the filter DSL read ports captured at dialog
    creation.
    - They used to read the first *stored* message.
    - That silently swapped to a response's reversed ports after idle
      compaction drained old messages.

## [0.5.30] - 2026-07-24

### Changed
- The standalone Prometheus `/metrics` server now has its own `metrics`
  feature (enabled by default).
  - It is no longer gated behind `api`.
  - It uses a raw TCP listener with no axum/tokio.
  - So `--metrics` now works in the default build, which does not enable
    `api`.
  - Previously it silently did nothing there.

### Fixed
- `sipnab_messages_total` now reports the same value from the REST `/metrics`
  endpoint and the standalone metrics server.
  - Both count SIP messages by method.
  - The REST endpoint previously counted one per dialog.
  - That undercounted every multi-message dialog.
- The synthetic packet builder (pcap export of SIP messages) truncates a SIP
  payload larger than a single IPv4 datagram can hold.
  - So the IP/UDP length fields match the bytes written.
  - Before, the fields saturated while the full oversized payload was
    appended.
  - That left header and content disagreeing.
- `GET /v1/streams/{ssrc}` now returns the most-active stream when several
  streams share an SSRC (endpoint collision).
  - It does so deterministically.
  - Before, an arbitrary match could let a colliding orphan shadow the real
    media stream.
- The event-exec engine now kills and reaps a child process whose status check
  errors.
  - It used to forget it.
  - The child could previously linger as a zombie.
- A 200 OK to INVITE that races a CANCEL now correctly establishes the call
  (Canceled → InCall), per RFC 3261.
  - Before, a call that was actually answered stayed stuck in the Canceled
    state.
- A 401/407 auth challenge to REGISTER no longer marks the registration
  Failed.
  - Challenges are intermediate. The client re-registers with credentials.
  - So the dialog stays auth-pending until a genuine failure or a 200 OK.
- Call answer time (`answered_at`) is now pinned to the initial INVITE's
  CSeq.
  - So a re-INVITE's 200 OK can no longer be recorded as the call's answer
    time.
  - That corrupted setup/ring metrics.
- `cseq()` returns only the single RFC 3261 method token.
  - It drops trailing garbage (`1 INVITE extra` → `INVITE`).
  - That garbage previously defeated method comparisons in timing.
- The From/To user is now extracted from the actual addressable URI.
  - That is inside the angle brackets of a name-addr, or the bare addr-spec.
  - It is never a quoted display name.
  - So a crafted `"sip:evil@x"` display name can no longer spoof the user.
  - A non-sip URI such as `tel:` yields no user.
- `--split filesize:N` now counts each record's on-disk framing, not just the
  payload.
  - The framing is the pcap record header, or the pcap-ng EPB overhead.
  - So rotation fires at the intended file size, instead of systematically
    overshooting it.
- HEP v3 packet building now truncates an oversized SIP payload to fit the
  protocol's 16-bit length fields.
  - Before, the total length could wrap into a corrupt header that a collector
    would misframe.
- The pcap-ng reader resets its timestamp resolution and link type to the
  defaults at each Section Header Block.
  - So a multi-section capture whose later section omits `if_tsresol` no
    longer inherits the previous section's resolution.
  - That misread packet timestamps.
- WAV export from the call list now saves the audio of the row the user has
  highlighted.
  - The selection is resolved against the displayed order (filter + search +
    sort).
  - It used to resolve against raw store order.
  - Under an active filter or sort, that exported a different dialog's audio.
- The "clear matching / clear non-matching" call-list actions now evaluate each
  dialog against its real RTP streams.
  - Previously they passed an empty stream slice to the filter.
  - So a dialog that matched only via a stream criterion was misclassified.
    - The criteria are `rtp.codec`/`rtp.mos`/`rtp.jitter`/`rtp.loss`.
  - In "clear non-matching", such a dialog was wrongly deleted.
- RTCP-reported jitter is now converted from RTP-timestamp units to
  milliseconds (`jitter * 1000 / clock_rate`).
  - That happens before it overwrites a stream's jitter estimate.
  - It used to be stored raw.
  - The old code fed MOS a jitter 8x too large for an 8 kHz stream.
- The RTCP cumulative-packets-lost field is now decoded as the 24-bit *signed*
  value RFC 3550 specifies (sign-extended into an `i32`).
  - A negative count (net duplicates) previously zero-extended into a huge
    positive loss total.
  - Stream loss counters clamp a negative value to zero.
- Interarrival jitter now interprets the RTP-timestamp difference as a signed
  (`i32`) transit delta.
  - So a reordered packet no longer produces a ~4.29e9-unit spike.
  - That spike corrupted the estimate.

## [0.5.29] - 2026-07-23

### Security
- The REST API now rate-limits **before** authenticating.
  - So a flood of wrong-token requests is throttled per-IP (503).
  - It no longer returns an unbounded stream of 401s.
  - That closes an unlimited-speed Bearer-token brute-force window.
- The SIP parser's per-line length cap now bounds a single *unfolded* header
  line, not only folded continuations.
  - A multi-megabyte header with no continuation lines is rejected
    (parse_error, header dropped).
  - It is no longer buffered whole.
- The HEP receiver's per-peer rate limiter fails closed when its tracking
  table is full.
  - A brand-new source IP is dropped, rather than bypassing the per-peer cap.
  - So a many-source-IP flood can no longer exhaust the table to win a free
    pass.
  - This does not affect already-tracked peers.
- TLS keylog entries now zeroize all key material on drop.
  - That covers the secret, the client random, and the label.
  - It goes through the `zeroize` crate, a non-elidable write.
  - It replaces a plain byte loop.
    - The compiler could optimize that loop away.
    - It never cleared the label.
- The generated `tshark` command now POSIX-quotes every interpolated value:
  - input file,
  - device,
  - BPF and display filters.
  - Embedded single quotes get proper `'\''` escaping.
  - So a crafted filename or filter can no longer break out of the quoting to
    inject shell words.
- The Mermaid call-flow export escapes untrusted SIP-derived labels.
  - Message and participant labels are neutralized for the Mermaid layer.
    - Newlines become spaces.
    - `#;<>` become Mermaid entity codes.
  - The standalone HTML export additionally HTML-escapes the whole diagram.
  - That closes an XSS: a crafted label could close the `<pre>` block and
    inject a live `<script>`.

### Fixed
- pcap loading in the TUI now routes packet timestamps through the shared,
  hardened `pcap_ts_to_chrono` converter.
  - It clamps `tv_usec` before the microsecond→nanosecond multiply.
  - The previous raw `(tv_usec as u32) * 1000` overflowed on a crafted or
    nanosecond-precision capture.
    - It panicked in debug.
    - It gave a wrong timestamp in release.
- Four UTF-8 byte-boundary panics reachable from real input.
  - All now go through a shared `text::floor_char_boundary` helper, or
    whole-character slicing:
    - `--payload-limit` truncation mid-character in CLI output.
    - The TUI filter-field renderer:
      - cursor on a multibyte character,
      - cursor past the visible field width,
      - unfocused truncation mid-character,
      - plus the filter dialog's byte-stepping cursor when typing/editing
        multibyte text.
    - The save/file-open path cursor cell.
      - The two duplicated span builders are now one.
    - `--alert` duration parsing with a multibyte suffix.
      - It now reads as an invalid suffix, instead of panicking.

## [0.5.28] - 2026-07-23

### Documentation
- Crate-wide documentation pass.
  - It covers every module, function (public, private, and test), type,
    field, and constant.
  - That spans `src/`, all integration test crates, and the fuzz targets.
  - Each now carries rustdoc describing:
    - purpose,
    - arguments,
    - returns,
    - errors,
    - and explicit side effects (I/O, locks, subprocess execution, privilege
      drops, raw-socket sends, detector/cache state).
  - `clippy::missing_docs_in_private_items` enforces it going forward.
  - That sits alongside the existing `missing_docs` gate.
  - CI clippy runs `-D warnings`.
  - Around twenty stale or misattached doc blocks were corrected to match the
    code.
  - ~250 code-improvement observations recorded during the audit are filed in
    `tasks/todo.md`.

### Added
- Capture: SIP over SCTP.
  - `parse_packet` now decodes the SCTP common header and chunk stream.
  - It extracts the SIP payload from the first complete (B+E) DATA chunk.
  - It recovers the real source/destination ports.
  - Any truncated or malformed SCTP input fails closed to an empty payload.
    - So downstream never misreads transport bytes as SIP.
  - Single unfragmented DATA chunk per packet.
  - Multi-packet fragment reassembly is a documented follow-up.
  - Enables SIGTRAN/Diameter (3GPP IMS) environments.
- TUI: packet-loss % trend row on the quality dashboard.
  - It sits alongside the existing MOS and jitter sparklines.
  - Good/warn/bad loss thresholds set its color.
  - A legend names all three metrics with units.
  - That completes the real-time MOS/jitter/loss view.
- TUI: call-timeline view (`T` from the call list).
  - It is a horizontal, proportional time axis of call phases.
    - setup → ringing → in-call → teardown,
    - or the failed/canceled path.
  - It is derived from dialog timing milestones.
  - It has:
    - per-phase duration labels,
    - phase colors,
    - a legend,
    - and a PDD/ring/setup/teardown summary line.
  - It degrades gracefully for never-answered calls and dialogs without timing
    data.

### Fixed
- Privilege drop: a nonexistent `--user` is now reported as "not found".
  - It comes with the `useradd`/`--user` guidance.
  - This applies on hosts whose NSS stack (e.g. sss/systemd modules) signals a
    missing user via an `ENOENT`/`ESRCH` return from `getpwnam_r`.
  - Before, it surfaced a raw "No such file or directory" OS error.
  - This does not affect plain-glibc hosts.

## [0.5.27] - 2026-07-22

### Fixed
- Build: replace ambiguous TUI controller glob re-exports with explicit
  imports.
  - That eliminates 14 future-incompatible Rust warnings.
  - It preserves the public key-action API and narrower internal handler
    visibility.

## [0.5.26] - 2026-07-22

### Fixed
- TUI: on a call-flow page filtered to one transaction (`f`), the detail-pane
  header counted position/total over the whole dialog.
  - So a short transaction late in a long dialog rendered a 3-row ladder
    titled `[12/13]`.
  - That counter looked stuck, and read as broken arrow keys.
  - The arrows worked.
  - The header now counts within the filtered transaction (`[1/3]`..`[3/3]`).
  - Unfiltered pages keep whole-dialog counts.

## [0.5.25] - 2026-07-22

### Performance
- TUI: the 0.5.24 churn-rebuild floor now covers every store-derived view, not
  just the call list.
  - Stream-list rows were re-filtered from the whole store on every frame and
    every keypress, under a blocking read.
  - They now derive once per tick into a keyed cache.
  - Keypresses navigate it lock-free.
  - These all refresh at the floor (~3/s) under data churn:
    - the quality-dashboard snapshot (rebuilt every tick while open),
    - the statistics aggregation (every dialog, every frame),
    - and the call-flow ladder relayout (forced per tick on busy captures,
      worst in extended/multi-leg flows).
  - User actions still refresh immediately.
  - A completed background pcap load clears the floors.
  - So every view reflects the file on the very next tick.

## [0.5.24] - 2026-07-22

### Performance
- TUI: arrow-key navigation no longer crawls on busy captures.
  - The displayed dialog list (filter + search + sort) was re-derived on every
    event-loop tick whenever the store changed.
  - On a loaded server, that meant this after every keypress:
    - a full filter-DSL pass,
    - a sort,
    - and a per-row clone.
  - Generation-driven rebuilds are now floored to one per 300 ms (~3
    refreshes/s).
  - Explicit user actions (filter, search, sort) still rebuild immediately.
  - Sticky-bottom autoscroll follows at the refresh cadence.

## [0.5.23] - 2026-07-22

### Added
- Docs: MCP walkthrough client-registration section.
  - It has a per-client config table and copy-paste snippets for:
    - Codex CLI (`config.toml` + `bearer_token_env_var`),
    - Cursor,
    - VS Code Copilot agent mode (`.vscode/mcp.json`),
    - Gemini CLI (`httpUrl`),
    - and Windsurf (`serverUrl` + `${file:<path>}` token interpolation).
  - It covers stdio, remote-SSH, and streamable-HTTP wirings.

### Fixed
- Site: the MCP Walkthrough page now appears in the docs sidebar and header
  dropdown.
  - It was reachable only from the /docs index cards.
  - A new drift test:
    - pins every docs page into all three hardcoded nav lists,
    - keeps both sidebar templates in agreement,
    - and enforces unique page weights, so prev/next order stays
      deterministic.

## [0.5.22] - 2026-07-22

### Added
- Docs: step-by-step MCP deployment walkthrough (`docs/mcp-walkthrough.md`,
  website, wiki). It covers:
  - same-box stdio,
  - the three remote wirings:
    - SSH-launched stdio,
    - HTTP + bearer token,
    - SSH tunnel to a loopback bind,
  - a central HEP capture host, with OpenSIPS/Kamailio mirror config and Homer
    coexistence,
  - nginx-TLS exposure,
  - fleets,
  - and headless automation,
  - plus sizing, security, and troubleshooting guidance.
  - Every step is tagged by the host it runs on.

### Changed
- Homepage media ships as lossless animated WebP.
  - 4.86 MB → 3.23 MB, pixel-identical.
  - `demos/Makefile` converts each VHS render, and drops the intermediate GIF.
- ops: the Cloudflare CSP transform rule refreshes automatically after every
  Pages deploy.
  - It is hashed from the exact deployed artifact
    (`refresh_csp_hashes.py --site-dir`).
  - So stale-rule outages can no longer recur.
    - An example was dead homepage JS after an inline-script change.

## [0.5.21] - 2026-07-22

### Added
- TUI: live call-quality dashboard on `D`.
  - It ranks active streams worst-first by MOS.
  - It has jitter and packet-loss columns, and per-stream trend history.
  - Enter drills down to the stream detail view.
  - Snapshot tests cover it (empty and populated states).
  - It is listed in the help view and `docs/keybindings.md`.

## [0.5.20] - 2026-07-21

### Performance
- `-N --json` export rewritten.
  - It uses a buffered batch sink plus direct JSON serialization.
  - There is no intermediate `Value` tree.
  - ~29% faster wall-clock.
  - 98.5% fewer `write()` syscalls on the export path.
  - Output is byte-identical to 0.5.19.

### Fixed
- `-N` CLI output: `--show-empty` was a dead flag.
  - Bodyless SIP messages could only ever show their one-line summary.
    - These are all responses, `OPTIONS`, `REGISTER`, `ACK`, `BYE`, and
      in-dialog `SUBSCRIBE`.
  - Their header block (From, To, Call-ID, CSeq, Via, Contact and every
    other header) was unreachable.
  - `--show-empty` (new alias `--full`) now prints the full headers of
    bodyless messages, as documented.
  - The terse one-line default stays the same.
- TUI:
  - The call-list Method column is widened, so `SUBSCRIBE` never truncates.
  - The multi-leg ladder widens per leg count.
    - So arrow method labels don't truncate or collide.
  - Label collisions in dense multi-leg flows are resolved, instead of
    overdrawn.
- MCP stdio tests no longer race async pcap-replay ingestion on slow runners.
  - `list_dialogs` is polled until the fixture dialog appears.
  - That fixes a macOS CI flake.

### Changed
- TUI demo GIFs now carry synced keycap overlays showing the keys pressed
  (`demos/keycast.py` pipeline).

## [0.5.19] - 2026-07-20

No packet-path code changes versus 0.5.18.

- This release exists to ship build provenance and the reworked
  website/download experience.

### Added
- Sigstore build-provenance attestations on every release artifact.
  - That covers tarballs, `.deb`, `.rpm` and `SHA256SUMS.txt`.
  - It also covers the ghcr container image.
  - Verify a download with
    `gh attestation verify <file> --repo NormB/sipnab`.
  - Verify the image with
    `gh attestation verify oci://ghcr.io/normb/sipnab:<tag> --repo NormB/sipnab`.
- Download page:
  - A "Docker & automation" section:
    - ghcr image with pin-vs-latest tags,
    - version-pinned scripted install via `SIPNAB_VERSION`,
    - raw-URL fetch-and-verify,
    - latest-version discovery through the releases API.
  - On the Source tab: source archives, `cargo install`, and build-docs links.
  - In the all-files table: a sha256 column and a complete artifact inventory.
- Site footer states authorship and content licensing:
  - MIT / Apache-2.0 (code) · CC BY 4.0 (docs) · copyright.

### Fixed
- Download page platform tabs (Deb/RPM, Linux, Source) were dead in
  production.
  - The tab script's sha256 no longer matched the CSP header's allowlist.
  - So browsers silently blocked it.
  - We refreshed the CSP rule.
  - A pinned-hash test gate now fails any inline-script edit until the rule is
    updated.
- Footer rendered as three unstyled rows for returning visitors.
  - The stylesheet cache-buster was the release version.
  - Site-only changes never bump that.
  - So new HTML shipped against stale cached CSS.
  - The stylesheet URL now carries a content hash.
- GitHub Wiki benchmarks were stale (0.4.16 tables and a retracted perf
  claim).
  - The wiki-source docs are re-synced.
  - A drift gate keeps the benchmark tables identical between the wiki source
    and the website.

### Changed
- Site footer is a single non-wrapping row.
  - The Patreon / GitHub Sponsors / GitHub links moved out of the top nav into
    the footer, as icons.

## [0.5.18] - 2026-07-20

### Changed
- `-O` pcap output is written by a hand-rolled buffered writer, instead of
  libpcap's `Savefile` (WS8.3).
  - Classic pcap records go through a 512 KiB `BufWriter`.
  - They no longer take one FFI call + locked stdio `fwrite` per packet.
  - Per-packet write cost −43% (same-toolchain A/B).
  - +8–16% end-to-end single-core on x86.
  - End-to-end unchanged on the aarch64 reference host.
    - There, re-emit is bound by data volume rather than per-packet overhead.
  - This corrects the +8.3% first published for this entry.
    - That figure compared binaries of different build provenance.
  - Write errors (full disk, dead mount) now surface as errors.
  - libpcap used to discard them silently.

## [0.5.17] - 2026-07-20

### Added
- `--strip-secrets` now reads gzip-compressed input (`.pcapng.gz`), like every
  other path.
  - The sanitized output is always written uncompressed.

### Fixed
- wasm32 builds are warning-free again.
  - The six `SipnabSession` counter accessors were missing doc comments.

### Changed
- Dependencies (minor/patch group):
  - clap 4.6.2,
  - regex 1.13.1,
  - serde 1.0.229,
  - anyhow 1.0.104,
  - thiserror 2.0.19,
  - rustls 0.23.42,
  - tokio 1.53.0,
  - http-body-util 0.1.4,
  - jsonschema 0.48.1,
  - and friends.
- Benchmarks re-measured on 0.5.16/aarch64:
  - multi-core scaling +13–30%,
  - carrier sweep +31–107% vs the 0.4.16 session.
  - WS8.1/WS8.2 track two regressions.
- The ruby CodeQL job is gone from CI.
  - It matched only the Homebrew formula.

## [0.5.16] - 2026-07-19

### Added
- **Gzip-compressed captures open transparently everywhere.**
  - Consider a `.pcap`/`.pcapng` file that is gzip-compressed.
  - That includes one mislabeled as plain `.pcap`.
    - It previously failed with
      `Not a pcap/pcapng file (magic: 0x00088b1f)`.
    - That magic is the gzip header, read as a little-endian word.
  - It is now decompressed automatically, the way Wireshark does.
  - The native CLI/TUI paths already gunzipped.
  - Now these do too:
    - the browser analyzer,
    - and the TUI's pcapng-metadata pass (NRB names / DSB secrets).
  - They share one bounded core:
    - 1 GiB inflation cap (a decompression bomb is refused, not
      materialized),
    - concatenated gzip members supported,
    - zero-copy passthrough for plain files.
  - The analyze page accepts `.pcap.gz`/`.pcapng.gz`.
  - When it gunzipped, it shows a notice with compressed → decompressed sizes.
  - A gzip stream wrapping non-capture data reports the decompressed magic,
    instead of a bare parse failure.
- The download page now carries the same left "On this page" sidebar as the
  docs pages. It covers:
  - quick install,
  - the four platform choices (which also switch the matching tab),
  - the all-files table,
  - and download verification.
  - A scrollspy tracks the reading position.

### Fixed
- **The analyze page had no site footer**
  - The template blanked the footer block.
  - Every page keeps the footer now.
  - A journey gate enforces it.
- **The filter demo showed nothing filtering.**
  - It searched `INVITE`.
  - That matches every dialog via `Allow:` headers.
  - So the list never narrowed.
  - The tape now types queries that visibly narrow.
  - A journey gate replays every tape query against the tape's own pcap,
    through the real TUI search path.

### Changed
- The site footer is restructured into two deliberate tiers:
  - brand + nav links,
  - and license and credits under a hairline.
  - It replaces one overloaded row that wrapped raggedly.

## [0.5.15] - 2026-07-18

### Fixed
- **Homepage demo images rendered with a broken font.**
  - The VHS demo tapes named "JetBrains Mono".
  - That font was not installed on the render host.
  - So ttyd/VHS silently fell back with broken metrics:
    - stretched letter-spacing,
    - clipped glyphs.
  - Pinned an installed monospace family (DejaVu Sans Mono).
  - Re-rendered every demo GIF and the hero still.
  - Bumped the asset cache-bust, so the fixed images are served.

### Added
- End-to-end journey tests for the site artifacts
  (`tests/site_journey_test.rs`, `tests/link_integrity_test.rs`):
  - every demo tape must name an *installed* monospace font,
  - every referenced demo asset must exist (no orphans),
  - every nav/docs link must resolve,
  - docs page weights must be unique,
  - and link text must not misdescribe its destination.

### Changed
- Documentation & site overhaul (also landing in this release):
  - per-parameter CLI examples with a coverage ratchet,
  - [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html) example-IP sweep,
  - the animated demos rebuilt on one shared style,
  - the Wiki gaps closed (Troubleshooting + REST API ported, MCP docs merged),
  - site navigation and learning-path reordered,
  - and the oversized `api.md`/`install.md` split into focused pages.

## [0.5.14] - 2026-07-17

### Fixed

- **Config**: a config using the valid `[sip]` section (`xcid_headers`) or the
  `[capture] promisc` key no longer emits a spurious "Unknown config key"
  warning at load.
  - `known_keys()` had omitted both, even though the code reads them.
  - Typos inside `[sip]` are still flagged.

## [0.5.13] - 2026-07-17

### Added

- **Security**: scanner-kill source-port spoofing (`--kill-spoof`, added in
  0.5.12) now covers **IPv6** as well as IPv4.
  - A raw `AF_INET6` socket (`IPV6_HDRINCL`) forges the victim's IPv6
    `ip:port`.
  - So the reply appears to come from the targeted listener.
  - The `sipnab_kill_responses_sent_total{mode}` metric stays the same.
  - Each family is opened best-effort.
  - So a host with only one stack still spoofs that family.

## [0.5.12] - 2026-07-17

### Added

- **Security**: scanner-kill responses (`-K`/`--kill-target`,
  `--kill-scanner`) can now **source-spoof** the victim's `ip:port` via a raw
  socket.
  - So the reply appears to come from the SIP listener the scanner targeted.
  - It no longer comes from sipnab's ephemeral port.
  - `--kill-spoof {auto|raw|ephemeral}` controls it (default `auto`):
    - `auto` spoofs when `CAP_NET_RAW` is available (already granted for live
      capture). Otherwise it falls back to the ephemeral source.
    - `raw` requires spoofing. It errors if the raw socket cannot be opened.
    - `ephemeral` never spoofs.
  - Linux-only. Other platforms always use the ephemeral source.
  - New metric
    `sipnab_kill_responses_sent_total{mode="raw"|"ephemeral"}`
    exposes which path was used.

## [0.5.11] - 2026-07-17

### Fixed

- **Security**: `-K` / `--kill-target` and `--kill-scanner` now actually
  transmit the SIP kill response to the scanner over UDP.
  - The worker previously did three things:
    - matched the target,
    - built the response,
    - and rate-limited it.
  - But it only logged `Scanner-kill: would send <N> byte response to <address>:<port>`, without putting anything on the wire.
    - pcap injection was a stub.
  - Send failures now surface as an error, instead of silently vanishing.
  - The response leaves from an ephemeral source port.
  - It does not leave from the SIP listener port the scanner targeted.
    - Source-port matching would need raw sockets / `CAP_NET_RAW`.
    - That is tracked as future work.

## [0.5.10] - 2026-07-17

### Added

- **Display**: `--proto-number` — annotate the transport tag with the IANA IP
  protocol number (`UDP(17)`, `TCP(6)`).
  - TLS and WS report their TCP carrier's number.
  - The number identifies the IP-layer transport, not the SIP framing.
- **Capture**: `-x` / `--quiet-bad-parse` — suppress the per-packet SIP
  parse-error diagnostic for SIP-looking-but-unparseable packets.
  - The packet is dropped either way.
  - Only the notice is silenced.

## [0.5.9] - 2026-07-16

### Added

- **TUI**: the F10 column selector now saves the current column layout with
  `s`.
  - It writes `[display] visible_columns` into your sipnabrc.
  - So it persists across runs.
  - Previously the layout had to be hand-edited into the config.
- **Capture**: `-S` / `--limitlen <BYTES>` — parse only the first N bytes of
  each packet.
  - This is independent of the capture snaplen and the display truncation.
- **Capture**: `--no-reassembly` — disable IP-fragment and TCP-segment
  reassembly.
  - It is the inverse of segment reassembly.
  - sipnab parses every packet standalone.

## [0.5.8] - 2026-07-16

### Added

- **Capture**: `-p` / `--no-promisc` — do not put the interface into
  promiscuous mode.
  - Promiscuous mode stays on by default for a named device.
  - It is never on for the `any` pseudo-device.
  - Also settable via `[capture] promisc`.
- **SIP**: `[sip] xcid_headers` — configurable B2BUA leg-correlation header
  names (`sip.xcid`).
  - Defaults to `["X-Call-ID"]`.
  - Add carrier-specific headers (e.g. `["X-Call-ID", "X-CID"]`), so
    multi-leg calls correlate.
- **HEP**: two new options for `--hep-send`:
  - `--hep-auth <KEY>`: the Homer authenticate-key `0x000e` chunk. It is also
    read from `SIPNAB_HEP_AUTH`.
  - `--hep-id <ID>`: the capture-agent id `0x000c` chunk, default 1.
  - Previously the sender emitted no auth key, and a hardcoded capture id of 1.

## [0.5.7] - 2026-07-16

### Added

- **Security**: `-K` / `--kill-target <ADDR[:PORT-RANGE]>` — targeted scanner
  kill.
  - It sends the kill response to any SIP request whose source matches the
    given address and an optional port range.
    - Examples: `192.0.2.1:5060-5090`, `[::1]:5060`.
  - It does so regardless of UA/behavioral detection.
  - Repeatable.
  - It spawns the kill worker on its own. So `--kill-scanner` is not required.
  - Malformed targets are rejected at startup.

## [0.5.6] - 2026-07-16

### Added

- **Matching**: new `-e` / `--match <PATTERN>` flag — the the terminal SIP
  tools payload match-expression.
  - A regex is tested against the whole raw SIP message.
  - Once any message in a dialog matches, every later message of that dialog
    is emitted too (dialog-following).
  - It honors `-i`/`-v`/`-w`/
    `--single-line`.
  - It is independent of the trailing BPF filter positional.

### Fixed

- **CLI**: corrected a misleading `--help` example.
  - It presented `'INVITE sip:'` as a BPF filter.
  - That is not valid BPF.
  - The examples now show a real BPF filter and the new `-e` payload grep.

## [0.5.5] - 2026-07-13

### Added

- **TUI**: `w` toggles line wrapping in the call-flow detail panel.
  - With wrapping off:
    - long header lines truncate,
    - ←/→ scroll the focused panel horizontally,
    - and a horizontal scrollbar tracks the widest line along the panel's
      bottom edge.
  - `End` in the focused panel now jumps to the bottom of the message.
  - `Home` also rewinds the horizontal scroll.

### Fixed

- **TUI**: the call-flow detail panel's scrollbar and scroll range are now
  computed from the *wrapped* rows that actually render.
  - Some messages had long headers that wrapped past the pane height, while
    their logical line count fit.
  - They showed no scrollbar, and ignored Up/Down.
  - Line wrapping also switched from word-wrap to full-width character wrap.
  - So row accounting is exact.

## [0.5.4] - 2026-07-13

### Added

- **Packaging**: releases now include `.rpm` packages (RHEL/Fedora) for
  `x86_64` and `aarch64`.
  - Each comes in standard and `-noaudio` variants.
  - That mirrors the `.deb` set (`contrib/rpm/build-rpm.sh`).
  - The v0.5.3 release was backfilled with RPMs built from the released
    binaries.

### Fixed

- **TUI**: the screen no longer flashes blank every few seconds on busy live
  captures, even when the displayed page isn't changing.
  - A render tick could lose the store-lock race to the processing thread.
  - It then flushed a frame with an empty main pane.
  - The next frame repainted it.
  - A tick now does one of two things:
    - draws from a consistent snapshot of both stores,
    - or skips the frame entirely, leaving the previous frame on screen.
  - Sustained contention forces a blocking frame after a few skipped ticks.
  - So a write-saturated capture degrades to a briefly stale frame, instead of
    a flickering or frozen UI.
  - Deferred save and audio-decode work now only runs after its status frame
    ("Saving capture.pcap…" or "Decoding audio…") actually painted.

## [0.5.3] - 2026-07-09

### Added

- **TUI**: pcap files now load on a background worker, with a live status
  line such as "Loading capture.pcap… 50000 packets".
  - Opening a large capture no longer freezes the interface.
  - Dialogs appear progressively while the file parses.
  - Saves and audio decode likewise defer behind a visible
    "Saving capture.pcap…" or "Decoding audio…" status.
  - The Mermaid clipboard copy runs detached, with a bounded wait.
    - So a wedged xclip can't hang the UI.
- **TUI**:
  - `n`/`N` jump to the next/previous search match in the raw-message view
    (wrapping, vim/less style).
  - `?` opens the help overlay from any view.
- **TUI**:
  - `NO_COLOR` is honored.
    - The theme collapses to terminal defaults.
    - That includes the previously hardcoded RGB status-bar background.
  - Terminals below 40x6 get an explicit too-small notice, instead of a
    garbled screen.
  - The live-capture empty state says it is waiting for traffic, instead of
    speculating about pcap files.
- **TUI**: some rebinds now warn at startup:
  - rebinding a key that a view already uses as a built-in,
  - or binding two actions to the same key.
  - Such rebinds silently never fired.
- **CLI**:
  - `--completions <shell>` generates bash/zsh/fish/elvish/
    powershell completion scripts.
  - `--help` groups its flags under section headings, instead of one flat
    list.
- **CLI**:
  - An unknown `--filter` field now names the field, suggests the closest
    valid one, and lists the valid set.
  - A typo'd `-d <device>` lists the available interfaces.
  - The docs list the exit codes (0/1/2).


### Fixed

- `--mcp` in a build without the `mcp` feature silently ran a plain batch
  capture with no server.
  - It now fails fast with exit 2, like every other feature-gated flag.
  - `--hep-listen` gates early too.
- Some API startup failures failed silently
, on a detached thread behind
  the TUI:
  - a busy `--api` port,
  - an unauthenticated non-loopback bind,
  - or TLS flags.
  - The listener is now bound before the TUI starts.
  - The error is fatal and visible.
  - Bad `--mcp-bind`/`--mcp-transport` values are fatal, instead of
    log-and-skip.
- The MCP `tail_dialogs` tool's `source_exhausted` field was a hardcoded
  `false` stub.
  - It now flips to `true` when a pcap replay is fully consumed.
  - So polling clients can stop.
- `--json-pretty` produced byte-identical output to `--json`.
  - It now pretty-prints each message.
  - It is still a parseable JSON stream.
- `--call-report` with an unknown Call-ID warned on stderr, but exited 0.
  - It now exits 1.
- An explicit `--portrange 5060-5061` lost to a config-file range.
  - clap couldn't distinguish it from the default.
- A filter expression could panic while rendering the parse error.
  - The trigger was exotic whitespace before a multibyte character at the
    error position.
  - The `filter_dsl_parse_is_total` property test found it.
  - Parsing is total again.
- The man page declared the wrong license and a stale version.
  - It said GPL-3.0-only instead of MIT OR Apache-2.0.
  - Both are fixed.
  - Drift tests plus a pre-commit gate covering docs version strings now guard
    them.
- **TUI**:
  - The F7 filter and `N` name dialogs closed and discarded the typed input on
    a validation error.
  - They now stay open, with the error shown inline.
  - The help overlay's stale `u` (From/To modes) and F2 (save formats)
    descriptions were corrected.
  - They are drift-tested.

### Changed

- **TUI**: in the F7 filter dialog, the **All** master checkbox moved above
  the method grid (above REGISTER).
  - Tab/arrow traversal follows the new order: text fields → All → methods →
    buttons.

## [0.5.2] - 2026-07-08

### Added

- **TUI**: `h` cycles the header-name display form.
  - The forms are: as captured / expanded / compact.
  - It works in every view that shows full message text:
    - raw message,
    - call-flow detail pane,
    - combined detail,
    - message diff.
  - It is a purely visual transform of the IANA-registered compact forms
    (for example `From:` ↔ `f:` and `Call-ID:` ↔ `i:`).
  - The capture is never modified.

### Fixed

- **TUI**: one Enter now commits the search prompt *and* opens the selection.
  - In the call list, it opens the flow of the starred ([*]) rows, or of the
    highlighted row.
  - In the stream list, it opens the highlighted stream.
  - Previously the first Enter only silently closed the prompt.
  - A second press was needed.
- **TUI**: Space during stream-list search types into the query again.
  - The stream list has no row starring.
  - So 0.5.1's pass-through made it a dead key there.
  - Call-list behavior (Space stars) stays the same.
- **TUI**: the raw message view now binds End (jump to bottom).
  - That matches every other scrollable view, and what F1 help already
    claimed.
- **TUI**: a flow-ladder label wider than the gap between its two participant
  pipes is truncated with an ellipsis.
  - It used to be dropped.
  - OpenSIPS' default "100 trying -- your call is important to us" previously
    rendered as a blank arrow.
- **TUI**: the F2 save popup was fixed at 20 rows.
  - That clipped the RTP/Media formats (WAV, RTP JSON) off the bottom.
  - The "save the stream as a WAV file" hint pointed at an option the popup
    never showed.
  - The popup now sizes to its content.
  - It scrolls the selected format into view on short terminals.
- **TUI**: cycling save formats mutated the path into `x.rtp.rtp.rtp`, one more `.rtp` on each cycle.
  - The two-segment `rtp.json` extension defeated the replace-after-last-dot
    logic.
  - The full extension is now replaced.
  - The popup leaves a user-edited path alone.
- Crash reports get a per-process sequence number in the filename.
  - Two panics in the same second from the same process previously overwrote
    each other's report.
- A `[crash]` config section no longer logs a spurious "Unknown config key:
  crash" warning.

## [0.5.1] - 2026-07-08

### Fixed

- **TUI**: while the search prompt is open (`/` or F3), two things now work:
  - Up/Down/PgUp/PgDn/
    Home/End move the highlight in the live-narrowed call and stream lists.
  - Space stars ([*]) the highlighted row in the call list.
  - Previously every key went to the query editor.
  - So the narrowed rows could not be navigated or selected until Enter
    committed the search.
  - Space remains a literal query character in the call-flow and raw-message
    searches.
    - There, message content legitimately contains spaces.

## [0.5.0] - 2026-07-06

> The v0.5.0 release assets were rebuilt on 2026-07-08 from the re-pointed
> tag.
> They additionally contain the fixes below, plus the new `-noaudio.deb`
> variants.
> Checksums differ from the 2026-07-06 build.
>
> - TUI: call/stream-list selection clamped on display-list shrink.
>   - It was a slice-out-of-range panic when a narrowed list got shorter.
> - TUI: Enter with two or more starred rows opens one chronologically merged
>   flow of all of them ().
>   - It has per-row dialog attribution in detail/raw/naming.
> - TUI: a persisted search query that narrows the list is shown on the status
>   line (`Search: /q`).
>   - F9 clears it, with the filter.
> - New `[crash]` config section.
>   - A panic hook restores the terminal.
>   - It writes a crash report with a full backtrace.
>   - It has an optional core-dump mode.
> - Filter popup gained an "All" master checkbox for the method grid.
> - pcapng writer now declares `if_tsresol=9`.
>   - Files previously read with all times inflated ×1000 ("year 58484").
>   - A repair script for old captures ships as
>     `scripts/repair_pcapng_tsresol.py`.
> - Call list gained a sortable Duration column alongside PDD.

### Added — activated the dormant fuzzing & property-test safety nets (WS7)

- The 11 compile-only libFuzzer targets now actually run on a schedule.
- Four new targets cover untrusted-input surfaces that had none.
- Three proptest properties assert semantic invariants the fuzzers can't:

- **Weekly `Fuzz` workflow** (`.github/workflows/fuzz.yml`):
  - A 15-target matrix runs each libFuzzer target on nightly.
    - The default is 300s, configurable via `workflow_dispatch`.
  - It is primed from the tracked seed corpora.
  - It uploads any crash/timeout reproducer as an artifact.
  - CI's existing `fuzz-check` still compile-checks the targets on every push.
- **New fuzz targets** for the untrusted-input surfaces that lacked one:
  - the pure-Rust pcap/pcapng reader (`sipnab -I hostile.pcapng`),
  - the DTLS-SRTP handshake observer,
  - TCP stream reassembly (structured segment interleavings),
  - and the hand-rolled SIPREC XML scanner.
- **Property tests** (`tests/property_test.rs`, proptest):
  - SIP build→parse field round-trip,
  - SDP build→parse→rebuild stability,
  - and the filter DSL as a total function on arbitrary text (parse + evaluate
    never panic).

### Changed — **BREAKING (library API, 0.5.0)**: typed errors for the crate-root parse/capture surface (WS6.1)

- The functions and types re-exported at the crate root no longer return
  `anyhow::Result`.
- They return structured, matchable error enums.
  - These are `sipnab::ParseError` / `sipnab::CaptureError`.
  - Both are `#[non_exhaustive]`.

- `parse_sip` / `parse_sip_bytes` / `parse_rtp_header` / `parse_sdp`
  → `Result<_, ParseError>`.
  - Example variants:
    - `TooShort { what, need, got }`,
    - `BadRtpVersion { version }`,
    - `NotSip { line }`,
    - `BadSdpVersion { version }`.
- `parse_packet` / `PcapReader::new` → `Result<_, CaptureError>`.
  - Example variants:
    - `UnsupportedLinkType(i32)`,
    - `EncapTooDeep { kind, limit }`,
    - `NetMonFormat`,
    - `UnknownFormat { magic }`.

- Some callers propagated these errors into `anyhow::Result`, or only
  `Display`ed them.
  - They keep working unchanged.
  - Both enums implement `std::error::Error`.
- Callers that matched on message text must switch to matching variants.
  - That is the point of the change.

- Additionally **BREAKING**: `Error::ConfigRead` / `Error::ConfigParse` now
  carry the underlying `std::io::Error` / `toml::de::Error` as a real
  `#[source]`.
  - The field is renamed `reason: String` → `source`.
  - So the error chain is inspectable via `source()`.

### Changed — **BREAKING (library API, 0.5.0)**: API-guidelines sweep (WS6.2)

- Sixteen growth-prone public enums are now `#[non_exhaustive]`.
- So adding a variant stops being a semver-major event.
  - Examples: a new fraud pattern, RTCP packet type, cipher suite or
    transport.
- The enums:
  - `FraudType`,
  - `DigestVulnerability`,
  - `RtcpPacket`,
  - `XrBlock`,
  - `TransportProto`,
  - `SdpEvent`,
  - `OfferAnswer`,
  - `CorrelationReason`,
  - `Attestation`,
  - `VerificationStatus`,
  - `HepProtocol`,
  - `CipherSuite`,
  - `SrtpProfile`,
  - `TlsContentType`,
  - `TlsVersion`,
  - `SrtpSuite`.
- Downstream `match`es on these enums now need a wildcard arm.
- Closed RFC sets (e.g. `SdpDirection`, `G711Codec`) deliberately stay
  exhaustively matchable.

- Non-breaking in the same sweep:
  - `DialogStore` and `StreamStore` now implement `Debug`.
  - The crate root documents the semver status of `#[doc(hidden)]` modules
    (no guarantee).
  - The `SipMessage::to_*` accessors and the `as_str` receiver difference are
    documented in place, as deliberate naming decisions.
  - The wasm `get_*` exports also stay as they are.
    - They are a JavaScript-facing API consumed by the website's analyzer
      page.
    - There, `get`-prefixed accessors are idiomatic.
    - The exported names are the stable JS contract.

### Added — compiled doctests for the top library entry points (WS6.3)

- Every major entry point now carries a compiled, asserted example:
  - `parse_sip`,
  - `parse_rtp_header`,
  - `parse_sdp`,
  - `parse_packet`,
  - `PcapReader` (in-memory and `no_run` file variants),
  - `FilterExpr` (previously an `ignore`d fence),
  - `DialogStore`,
  - `StreamStore`,
  - `estimate_mos`,
  - `SipMethod::as_str`,
  - and matchable-error examples on `ParseError` / `CaptureError`.
- 17 doctests run in CI.
  - Up from 4 compiled + 1 ignored.
- Compiled examples are the only ones CI keeps honest.

## [0.4.19] - 2026-07-03

### Fixed — multi-stream (audio + video) SDP timeline

- Some calls offer more than one media stream (e.g. `m=audio` **and**
  `m=video`).
- They had the video leg dropped from the per-dialog SDP timeline / `--json`
  output.
- `extract_media_info` recorded only the first `m=` line.
- The timeline now aggregates codecs across **all** media descriptions.
  - It keeps `m=` order, de-duplicated.
  - So a video call lists both PCMU and H264/VP8.
- (RTP stream *linking* already tracked every media stream correctly.
  - Both audio and video streams associate to the dialog and resolve their
    codecs.
  - This only fixes the timeline/report view.)

### Added — all 19 IANA-registered compact header forms

- sipnab previously expanded only the ten RFC 3261 core compact header names
  (`c e f i k l m s t v`).
- The nine IANA-registered extension forms now expand too:
  - `a` Accept-Contact,
  - `b` Referred-By,
  - `d` Request-Disposition,
  - `j` Reject-Contact,
  - `o` Event,
  - `r` Refer-To,
  - `u` Allow-Events,
  - `x`
    Session-Expires,
  - `y` Identity.
- Two of these fixed real analysis gaps:

- **STIR/SHAKEN evasion fixed:**
  - Consider an INVITE carrying its PASSporT in the compact `y:` form
    (RFC 8224).
  - It was invisible to `--stir-shaken` analysis.
  - It remained fully valid to real verifiers.
  - Compact-form Identity headers are now extracted identically to the long
    form.
  - Regression test: `compact_identity_header_cannot_evade_extraction`.
- **Transfer tracking:**
  - A REFER using `r:` ([RFC 3515](https://www.rfc-editor.org/rfc/rfc3515.html)) now drives the `Transferring`
    dialog state and `refer_to`, like the long form.

- Determination and design are in docs/design/compact-headers-spec.md.
- SigComp ([RFC 3320](https://www.rfc-editor.org/rfc/rfc3320.html) "compressed SIP") remains explicitly out of scope.

### Changed — one canonical dialog/stream summary across all surfaces (WS3)

- "Dialog summary" was implemented five times:
  - CLI/NDJSON,
  - REST API,
  - MCP,
  - TUI save,
  - reports.
- The copies had drifted on the wire.
- All surfaces now project through
  `output::model::{DialogSummary, StreamSummary}`.
- A consistency test pins the shared shape.
- **Wire changes:**

- **MCP** `list_dialogs`/`tail_dialogs`/`find_problems`:
  - `message_count` → `msg_count`.
  - `method` is now the canonical SIP form (`INVITE`).
    - It was previously the Debug form `Invite`.
  - Rows gain `duration_sec` and `timing`.
- **REST API** `/v1/dialogs`: `from`/`to` → `from_user`/`to_user`.
  - The values always were the URI user parts.
- **TUI JSON save**:
  - `message_count` → `msg_count`.
  - `created_at` gains full RFC 3339 precision.
  - Rows gain `updated_at`/`duration_sec`.
- RTP JSON save:
  - `mos`/`jitter_ms`/`loss_pct` are no longer rounded to 1 decimal.
  - MOS now comes from the single E-model in `rtp::quality`.
    - This path carried its own divergent copy.
  - An unset codec serializes as `null`, instead of `"unknown"`.
- The browser/WASM `get_dialogs` surface intentionally keeps its current
  shape.
  - Website JS consumes it.
  - docs/design/maintainability-perf-spec.md tracks unifying it.

## [0.4.18] - 2026-07-02

### Fixed — TUI correctness sweep

**Message visibility (critical):**
- **OPTIONS/REGISTER keepalives are no longer misclassified as
  retransmissions.**
  - Retransmission identity now includes the top Via branch.
    - That is the RFC 3261 transaction ID.
  - So distinct transactions that reuse Call-ID + CSeq all render in the
    ladder.
    - That is the common keepalive pattern.
  - Messages without a branch (RFC 2543 peers) keep the CSeq-identity
    fallback.
- **Folding is identical in every timestamp mode.**
  - Fold decisions were keyed on list positions.
  - `Scaled` mode's spacer rows shifted those positions.
  - So which messages were visible depended on the time-unit setting.
  - Every ladder row now carries the index of the raw message it renders.
  - Folds, expansion and selection are keyed on that.
- **Fold headers show their count on the arrow** (`OPTIONS (+2 retx)`).
  - The off-arrow annotation was hidden under the split detail pane.
  - That made folds read as silent data loss.
  - The ladder pane clips annotations.
- **`e` expands the fold you have selected**, and re-collapses it.
  - It is header-keyed.
  - It reveals all retransmissions of the run.

**Selection & filters:**
- **Enter opens the row the user sees.**
  - These all resolve against the same displayed list the renderer draws
    (filter + search + sort):
    - selection,
    - navigation bounds,
    - counts,
    - and endpoint lookups.
  - Sorting or searching no longer opens the wrong call.
- **Reversing the sort on the default `#` column works**
  - It was a no-op.
- **Multi-select checkmarks are keyed by Call-ID**
  - So re-sorting, filtering or new traffic can no longer silently transfer a
    checkmark to a different call before save/clear acts on it.
- **Filter fields match literally.**
  - User text is regex-escaped.
  - `a+b` means the user `a+b`.
  - `(`/quotes/backslashes can no longer break the filter.
- **The Payload filter field works**
  - A new `payload` DSL field matches the raw message content of a dialog.
- **The stream list honors search and the active SIP display filter**
  - It does so via each stream's associated dialog.
  - Unassociated streams stay visible.
- Smaller fixes:
  - Search reopen keeps the query for refining.
  - The call-flow detail pane shows the selected message, even with folds or a
    transaction filter active.
  - Per-call state (marks, folds, diff selection) resets when opening a
    different call.
  - Esc from a raw message returns to the view it was opened from.

**Navigation:**
- **Scroll offsets are clamped to content everywhere**
  - That covers: raw message, combined detail, stream detail, call-flow
    ladder, statistics, diff.
  - `End` lands on the last page, instead of a blank screen.
  - Over-scrolling no longer strands `Up` presses.
- **The Statistics and Message-diff views scroll** (arrows, PgUp/PgDn,
  Home/End).
  - Long content was previously truncated, with no way to see it.
- Missing keys added:
  - `End` (raw message, stream detail),
  - `PgUp`/`PgDn` (stream list).
- The call-flow ladder keeps the selection inside the real viewport.
  - No more hardcoded 20-row guess.
- **Mouse wheel scrolls every view.**
- Key bursts/pastes are drained per frame, instead of one event per redraw.

**Keymap & settings:**
- Custom keybindings apply in the diff and combined-detail views.
  - quit/help were hardcoded there.
- A key rebound in the keymap wins over the built-in global `v`/`n`
  fallbacks.
- **Autoscroll works**
  - With the toggle on and the selection at the bottom, new calls pull the
    selection down (sticky-bottom).
  - A selection elsewhere is never yanked.
- **The syntax-highlight toggle works**
  - `s` in the raw view now actually renders plain text when off.
- `←`/`→` in the call flow explain themselves when the split pane is off.
  - They used to do nothing.
- The dead `call_flow_cache` is gone.

## [0.4.17] - 2026-06-24

### Call flow
- **RTP-in-flow is shown in every media segment, not just the first.**
  - A bar is now drawn after each INVITE transaction that carries media:
    - the initial call,
    - *and* each re-INVITE that re-establishes the stream.
  - It is keyed on the INVITE CSeq.
    - So a single transaction (early media + its confirming ACK) still draws
      only one.
  - Previously a same-codec re-INVITE drew nothing.
  - That made the ladder look like media stopped before the re-INVITE.
  - It actually flowed through to the BYE.
  - A re-INVITE that switches codecs still shows the new codec.
- **Dropped the redundant "active" from the bar label**
  - It now reads `RTP · PCMU`.
  - The codec on the in-flow channel already conveys "active".
- Homepage hero regenerated.
  - The call now shows RTP flowing in both segments (before and after the
    re-INVITE).
  - The label is `RTP · PCMA`.

## [0.4.16] - 2026-06-24

### Call flow
- **RTP-in-flow rendered as a centered double-rail channel.**
  - The media bar in the call-flow ladder now draws as a centered `═` double
    rail.
  - It spans the gap between the two endpoint pipes
    (`render::rtp_channel_bar`).
  - It is a sustained media channel, visually distinct from the single-line
    `─` SIP arrows.
  - It fixes the old byte-width centering.
    - That left a wide label aligned off to the left.
- **The bar shows the codec actually USED, not the SDP offer list.**
  - An INVITE may offer several codecs while the call lands on one.
  - The bar now shows that single codec.
  - Its source is the observed RTP stream's payload type (authoritative).
  - It falls back to the negotiated SDP answer codec, for SIP-only captures.
  - A re-INVITE that switches codecs (PCMU → G722) draws a fresh bar.
    - The new bar shows the new codec for the second media segment.
- **Early-media placement.**
  - A provisional (1xx) response carrying SDP opens the channel at that point
    (ringback/IVR).
  - It no longer waits until after the ACK.

### Performance
- **Batched reader→worker hand-off removes the `--cores` regression.**
  - Focused research isolated the cause of the throughput collapse past
    `--cores 2`:
    - It was *not* the RTP/dialog reconstruction. Idle workers regressed
      identically.
    - It was *not* CPU starvation. There were 14 idle cores.
    - It was the **per-packet channel hop**.
  - Every send bounced a cache line across cores.
  - That coherency traffic scaled with worker count.
  - The reader now batches ~128 packets per shard into one channel send.
    - Channel depth is measured in batches.
    - So the in-flight packet cap stays the same.
  - That amortizes the cross-core hop ~128×.
  - Setup: the aarch64 runner (Jetson Thor, 14 cores), 535k-packet carrier
    corpus, median-of-5.
  - The cliff is gone.
  - Throughput holds **flat at ~2.2–2.5M pkts/s from cores 2 through 8**.
  - Before, it collapsed 1.9M → 842k → 500k:

  | cores | before | after |
  |---|---|---|
  | 2 | 1.91M | **2.51M** |
  | 4 | 0.84M | **2.26M** |
  | 8 | 0.50M | **2.16M** |

  - `--cores 4/8` were previously *slower* than single-threaded.
  - They are now the fastest.
  - The remaining flatness past cores 2 is the raw ceiling of the single
    sequential pcap reader.
    - That is read + buffer copy + host-pair peek.
    - It is the expected serial stage.
  - We measured CPU pinning and ruled it out as a fix.
    - +3–5% at cores 2/4, within noise.
    - ~0% at cores 8.
  - Affinity cannot eliminate coherency traffic on a single-cluster SoC with
    per-core-private L1d/L2.

## [0.4.15] - 2026-06-24

### Performance
- **SIMD CRLF scanning in the SIP parser** (`memchr`).
  - `find_crlf` is called per header line.
  - It replaced its scalar `windows(2).position()` with SIMD `memchr`.
  - The semantics are byte-identical.
  - A parity test validates that over the adversarial edge cases:
    - bare `\r`,
    - trailing `\r`,
    - embedded NUL,
    - empty.
- **Fused offline multi-core front-end.**
  - `--cores N` now reads the pcap directly and shards in one thread
    (`run_offline_parallel_file` + `peek_host_pair`).
  - That eliminates:
    - the separate capture-reader thread,
    - and the semaphore-capped channel between read and shard.
  - This lifts the `--cores 2` peak.
    - Carrier 40k corpus, aarch64: ~1.81M pkts/s.
    - That is **2.4× the terminal viewer**, while fully reconstructing calls +
      RTP streams.
  - `--cores 2` is the sweet spot.
  - Past 2–3, the ceiling is the single sequential pcap reader (and SoC memory
    bandwidth), not CPU count.

### Added
- **`Ctrl+R` toggles RTP-in-flow** in the TUI.
  - It is an alias for `F6`.
  - It is for terminals/
    recorders that can't send function keys.

### Changed
- Homepage hero now shows **real bidirectional RTP media** flowing in the
  call-flow ladder.
  - REGISTER → INVITE → RTP → re-INVITE → RTP → BYE.
  - Regenerated from a real PII-free capture.

## [0.4.14] - 2026-06-24

### Changed
- **`--jobs N` renamed to `--cores N`**
  - That is clearer for a capture analyzer.
  - `--jobs` was build-tool jargon.
  - Same semantics: offline reconstruction worker count.

### Added / Performance
- **Parse parallelization.**
  - The multi-core engine now shards *raw* packets.
    - It uses a cheap link+IP-header host-pair peek,
      `capture::parse::peek_host_pair`.
  - So each worker does its own parse + reassembly.
  - A single dispatcher no longer parses serially.
  - A flow's packets share a host pair, and route to one worker.
  - That keeps reassembly correct.
- **mimalloc** is now the native binary's global allocator.
  - Offline ingestion does one heap allocation per packet.
  - So the allocator was on the hot path.
    - It was ~7.5% of instructions in a callgrind profile.
  - This was the single biggest win.
- **`ahash`** replaces SipHash for the per-packet stores (`StreamStore`,
  `DialogStore` maps/indexes).
  - SipHash was ~7% of instructions.
  - ahash is far faster.
  - It stays DoS-resistant (random-seeded) for attacker-controlled keys.
- **`profiling` build profile** (`cargo build --profile profiling`)
  - Release codegen, with full symbols for perf/valgrind.

  - Combined result (40k-call carrier corpus, aarch64):
    - **`sipnab --cores 2` runs at ~1.57M pkts/s — 1.87× faster than the
      terminal viewer** (840k).
    - It does that while reconstructing all calls and full RTP-stream stats.
    - The terminal viewer does not do that.
  - The sweet spot is 2–3 cores.
  - Higher core counts regress.
    - The single dispatcher + store merge is the next bottleneck.

## [0.4.13] - 2026-06-24

### Added
- **Multi-core offline reconstruction (`--jobs N`).**
  - It applies to an offline pcap (`-I`) with `N>1`.
  - A dispatcher runs the serial L2/L3/L4 parse + reassembly.
  - It shards each packet by **host pair** to `N` worker threads.
    - Host pair is direction-independent.
    - So a flow and its bidirectional RTP stay on one worker.
  - The workers have thread-local dialog + stream stores.
  - At EOF the stores merge, with a global stream↔dialog reassociation.
  - That reproduces the single-threaded result, even when a call's SDP and its
    RTP were sharded to different workers.
  - Default `--jobs 1` stays the same.
  - It covers dialog + RTP-stream reconstruction, and `--report`/`--json`.
  - Advanced features stay single-threaded:
    - live capture,
    - per-message output ordering,
    - security detectors,
    - SRTP.
  - Measured 2.14× on a 40k-call carrier corpus.
  - Parity validated at jobs 1/2/4/8/12.

### Fixed
- **Per-RTP-packet quality-event overhead.**
  - For every RTP packet, the hot path did two things:
    - rebuilt a `StreamKey`,
    - and did a second stream-store lookup.
  - It did that only to call `fire_quality_event`.
  - That call no-ops when `--on-quality` is unset.
  - It is now guarded on `EventExecEngine::quality_events_enabled()`.
  - +21% throughput on the 20k-call carrier corpus (5.15s → 4.07s).

## [0.4.12] - 2026-06-24

### Fixed
- **O(n²) carrier-scale throughput collapse eliminated** (SNB-0015).
  - Processing a pcap with many concurrent calls collapsed super-linearly.
    - At 20k→30k→40k calls, throughput fell 340k→116k→47k pkts/s.
    - Load went ×1.6. Wall-time went ×10.
    - Cores were idle, and RSS was <1 GiB.
    - So it was algorithmic, not resource-bound.
  - There were two independent O(n²) sources in `StreamStore`.
  - Both were keyed on the active-stream count:
    - `link_endpoint`/`link_to_dialog` scanned the **entire** stream table.
      - They did it on every SDP-bearing SIP message, to find the streams on a
        media endpoint.
      - That is O(streams) per message, O(calls²) overall.
      - They now use an `endpoint_index`
        (`HashMap<(IpAddr,u16), Vec<StreamKey>>`).
      - It is maintained on insert/evict/clear, like the existing `ssrc_index`.
      - So linking is O(matching streams).
    - `ensure_capacity` evicted one stream at a time with
      `shift_remove_index(0)`.
      - That is O(n) on an `IndexMap`.
      - Past `--max-streams`, every new stream paid an O(streams) shift.
        - The default is 50000, reached at ~25k calls.
      - That is O(calls²). It was the **dominant** term.
      - It is the same bug `DialogStore` already fixed.
      - It now evicts in batches (10%) via `drain`.
      - That amortizes the shift to ~O(1) per insertion.

  - Result (14-core host, carrier SIP+RTP corpus ~93% RTP, offline):
    - 30k calls 27.68s→8.19s (3.4×),
    - 40k calls 90.95s→17.02s (5.3×),
    - 40k throughput 47k→251k pkts/s.
  - All calls are still reconstructed.

### Added
- **`SIPNAB_PERF_STATS=1` batch probe.**
  - It emits `endpoint_link_scan_visits` and `evict_shift_work` at the end of a
    batch run.
  - That is the per-run work that was quadratic.
  - So the scaling is observable, and a regression is caught early.
  - A performance-contract unit test guards each.

## [0.4.11] - 2026-06-24

### Added
- **`--alert-json` structured alert channel.**
  - Security alerts could previously only be consumed by scraping the human
    `[ALERT] <type> src=<ip> <detail>` stderr line.
  - That is brittle to any format change.
  - With `--alert-json`, each fired alert is also emitted as one JSON object
    per line on **stderr**: `{"ts","alert","src","detail"}`.
  - That is a stable machine channel.
  - stdout stays reserved for `--json` message output and the stdio MCP wire.
  - So the JSON alert lines go to stderr. That is safe even mid-MCP-session.
  - `serde_json` escapes attacker-controlled detail.
  - So a crafted UA/Call-ID can't break the line, or inject a field.

## [0.4.10] - 2026-06-23

### Fixed
- **IPv6-fragmented SIP is now reassembled and decoded** (SNB-0014).
  - The IPv4-fragment fix (SNB-0011, 0.4.9) handled IPv4 only.
  - IPv6 carries fragmentation in a **Fragment extension header**, not the base
    header.
  - But `parse_packet` hardcoded `ip_id`/`fragment_offset`/`more_fragments` to
    `None/None/false` for IPv6.
  - So `PacketProcessor` never routed IPv6 fragments to the reassembler.
  - Each fragment was mis-parsed as a whole datagram.
  - That silently dropped the message.
    - A large INVITE with SDP over IPv6 decoded to 0.
    - tshark saw it.
  - `parse_packet` now walks the IPv6 extension headers.
  - On a Fragment header, it pulls its offset / MF / 32-bit identification.
  - So the reassembler keys and reassembles it.
  - `reparse_transport` then recovers the transport header from the
    reassembled payload.
  - `ParsedPacket.ip_id` widened `u16 → u32`.
    - The IPv6 fragment id is 32-bit.
    - The IPv4 16-bit id casts up.

## [0.4.9] - 2026-06-23

Hardening release, driven by an adversarial review of the `siptest` harness.

- New fixtures and a field-level cross-check surfaced five real defects.
- Each was fixed tests-first (red → green), with adversarial-input coverage.

### Added
- **`--json` now emits `contact` and the raw `sdp` body** (SNB-0009).
  - `contact` carries the `Contact` header.
  - `sdp` is the raw body.
    - It is emitted only for `Content-Type: application/sdp` with a
      valid-UTF-8 body.
  - That lets consumers cross-check:
    - the routing target,
    - and the negotiated media (connection / `m=` / `a=rtpmap`) that
      dynamic-PT decode relies on.
  - `schema_version` stays 1 (optional fields).
  - This release updates the schema and `docs/output-formats.md`.
- **Extension-enumeration detection** (SNB-0010).
  - The scanner detector now tracks the set of distinct target extensions
    probed by a single source within the window.
    - The extension is the To user, falling back to R-URI.
  - It raises `detection=enumeration` when that set exceeds a threshold.
  - That catches a **UA-randomized, INVITE-based, or low-and-slow** sweep.
  - Signature (`ua_pattern`) and pure-rate detection both miss such a sweep.
  - INVITE now also counts toward the rate signal.
  - Bounded per source.
- **Deterministic parser-robustness test** (`tests/fuzz_corpus_replay.rs`).
  - It is a stable-toolchain no-panic gate.
  - It drives `parse_sip`/`parse_sdp`/
    `parse_rtp_header`/`parse_rtcp`.
  - It uses an adversarial seed set and a fixed mutation sweep.
  - It complements the nightly `cargo fuzz` targets.

### Fixed
- **IP-fragmented SIP is now reassembled and decoded** (SNB-0011).
  - After IP fragment reassembly, the buffer is the full IP payload (transport
    header + data).
  - The transport header was never re-parsed.
  - So ports stayed `0`.
  - The SIP parser saw the UDP header before the start line.
  - That dropped the message entirely.
    - An example is a >MTU INVITE with a large SDP on a real NIC.
  - Added `parse::reparse_transport`.
    - It recovers the ports/transport.
    - It strips the header before SIP parsing.
- **Out-of-order TCP: a gap-filling segment now completes a stalled push**
  (SNB-0012).
  - Sometimes the final segment (carrying PSH) arrived before an earlier one.
  - The push could not drain, because of the gap.
  - The later gap-filling segment had no PSH.
  - So the now-contiguous data was buffered forever, and never decoded.
  - The reassembler now remembers a pending push.
  - It flushes once the gap fills.
- **stdio MCP server exits on client disconnect** (SNB-0013).
  - `--mcp` over stdio spun until SIGINT, and ignored stdin EOF.
  - That leaked the process after a client disconnected.
  - The wait loop now also breaks when the stdio serve thread finishes.
  - The HTTP transport only ends on a signal, and this does not affect it.

## [0.4.8] - 2026-06-23

### Fixed
- **TCP: every SIP message in a coalesced segment is now decoded** (SNB-0008).
  - Over TCP, `Content-Length` delimits message boundaries, not packet
    boundaries.
  - So one segment can carry several complete messages.
  - The reassembly consumer previously wrapped each flush as a single message.
  - It parsed only the first, and silently dropped the rest.
  - That is the classic the terminal viewer (#466) weakness.
  - The TCP branch of `PacketProcessor::process` now frames the reassembled
    stream message-by-message (`frame_tcp_sip`):
    - scan to `\r\n\r\n`/`\n\n`,
    - read `Content-Length`, including compact `l`,
    - `message_end = headers_end + CL`.
  - It emits one packet per complete message.
  - A trailing incomplete message is held as bounded per-stream leftover
    (`tcp_sip_leftover`).
  - It is prepended to the next flush.
  - So a body split across segments completes cleanly, instead of being
    false-flagged malformed.
  - On FIN/RST, the held partial is surfaced (truncated) rather than dropped.
  - `sip::is_sip_message` gates the framing.
  - So TLS/WebSocket/binary TCP still passes through whole.

## [0.4.7] - 2026-06-22

### Fixed
- **Dynamic RTP payload types now resolve codec and clock rate from the SDP
  `a=rtpmap`** (SNB-0007).
  - Some streams are created after their SDP.
    - That is the normal order.
    - It is always so in offline pcap replay, where the INVITE/200 is parsed
      before any RTP packet.
  - Those streams were left at the 8 kHz default.
  - They reported `Codec ?`.
  - They reported a wrongly ~11×-inflated RFC-3550 jitter for 90 kHz media.
  - sipnab now remembers the negotiated endpoint, and applies it at stream
    creation.
  - So, for example, H.264 on PT 96 reports `H264 / 90000` with correct
    jitter.
  - The stream associates to its dialog.

### Added
- **TUI call flow: combined transaction/dialog detail.**
  - `a` opens a single scrollable view.
  - It stacks the full raw text of every message in the selected message's
    transaction.
  - `A` does the same for the whole dialog.
- **TUI call flow: transaction filter.**
  - `f` toggles the ladder between two views:
    - only the selected message's transaction (CSeq number + method, with ACK
      folded into its INVITE),
    - and the whole dialog.
- **TUI Name popup: multi-endpoint.**
  - `N` now offers every participant of the flow (or both ends of a
    stream/dialog).
  - `Tab`/`Shift-Tab` switch between them.
  - `Enter` applies all.
  - Previously only the first endpoint was editable.

### Changed
- **TUI call flow: the current row is shown by a full-row highlight**
  - It replaces a leading accent glyph.
  - That glyph shifted the whole row's content right by one column as the
    cursor moved.

## [0.4.6] - 2026-06-22

### Added
- Dialog report (`--report`) RTP Streams table gains critical per-stream
  analysis columns.
  - They sit alongside SSRC/Codec/Source/Destination:
    - **PT** (payload type number),
    - **Clock** (RTP clock rate),
    - **Lost** (absolute count) next to **Loss%**,
    - **Dur** (stream duration),
    - and **Kbps** (mean payload bitrate).
  - That makes these visible at a glance:
    - codec/clock mismatches,
    - one-way/short streams,
    - and bitrate anomalies.

## [0.4.5] - 2026-06-22

### Added
- Dialog report (`--report`) gains a `Code` column.
  - It shows the terminating SIP response behind each dialog's `State`.
    - Examples: `Completed 200`, `Failed 486`, `Canceled 487`.
  - So the precise outcome is visible, not just the generic state word.
    - Examples: 486 busy, 503 unavailable or 408 timeout.
  - A new `SipDialog::final_status_code()` backs it.
    - It is the highest final response on the INVITE CSeq.
    - It is `-` while the call is still in progress.

### Fixed
- Auth-challenged calls no longer report the 401/407 challenge as their
  outcome.
  - An INVITE challenged with 407 (or 401) and then answered now reports
    `200`.
    - The challenge is an intermediate step.
  - A call that is only ever challenged, with no authenticated retry, still
    reports the 401/407.

## [0.4.4] - 2026-06-19

### Added
- Cycleable From/To column display (press `u`).
  - When a SIP URI has no username, the column now falls back to the host
    (and optional port).
  - It no longer shows a bare `-`.
  - Four modes:
    - default (user else host:port),
    - host:port,
    - user,
    - and user@host:port.
  - Set the startup default with `--from-to-mode` or `[display] from_to`.
  - IP-literal hosts are name-resolved, like Source/Dest.
- Name mappings can be persisted into sipnabrc.
  - `[names] persist_to_config` writes `N`-dialog edits into a
    `[names.manual]` table.
  - The write preserves comments and other sections.
  - sipnab loads that table at startup.
  - Mappings continue to embed into PCAP-NG Name Resolution Blocks on save.
- The in-TUI F1 help now documents every keybinding. That includes:
  - name resolution `n`/`N`,
  - statistics `s`,
  - open `O`,
  - settings `F8`,
  - audio `Shift+P`,
  - and the new `u`.
  - It is scrollable (`↑`/`↓`/`PgUp`/`PgDn`).
  - A test guards against future keybinding/help drift.

### Fixed
- Filter dialog: SIP method checkboxes now start **all checked** (show
  everything).
  - Toggling them actually filters.
  - Unchecking every method shows nothing.
  - Clearing (`F9`) restores show-all.
- Corrected the `Ctrl+L` documentation.
  - It clears calls, same as `F5`.

## [0.4.3] - 2026-06-18

### Added
- Address name resolution (Wireshark-style).
  - It displays `host:port` / `fqdn:port` instead of `ip:port` in:
    - the call list,
    - call-flow participants,
    - and RTP stream views.
  - Press `n` to cycle Off / Static / DNS.
  - Press `N` to name the selected address in context.
    - It is saved to `~/.config/sipnab/hosts`.
  - Sources, in priority order:
    - operator mappings,
    - `/etc/hosts`,
    - then reverse DNS (PTR, on a background worker, off by default).
  - New `--resolve`, `--reverse-dns`, and `--names <FILE>` flags.
  - A new `[names]` config section.
- `--version` / `-V` now embeds the git commit (and a `-dirty` marker),
  alongside the version and feature list.
  - In the TUI, press `v` to show it in the status line.
  - It also appears on the help screen.
- `--setup-caps`: grants the binary the Linux capabilities needed for live
  capture, then exits.
  - It uses `cap_net_raw,cap_net_admin+ep` via `setcap`.
  - So the binary runs without `sudo`.
  - It re-invokes through `sudo` when not already root.
  - An `install.sh` wrapper runs `cargo install`, followed by this step.
- Call flow split view:
  - `Tab` switches keyboard focus between the ladder and detail panes.
    - The focused pane is highlighted, and shown in the status line.
  - Vertical scrollbars appear on either pane when its content overflows.
- The file-open browser (`O`) now lists gzip-compressed captures
  (`*.pcap.gz`, `*.pcapng.gz` and `*.cap.gz`).
  - That matches the loader, which decompresses them.
- pcapng metadata:
  - Name mappings are persisted into a Name Resolution Block (NRB), when
    saving with resolution active.
  - Embedded NRB names are read back when a pcapng is opened.
  - Embedded TLS Decryption Secrets Blocks (DSB) are fed to the decryptor on
    open.
    - A status-line alert says the file carries secrets.
  - `--strip-secrets <OUTPUT>` writes a secret-free copy of an input pcapng,
    without touching the original.
    - It is the `editcap --discard-all-secrets` analog.
  - See `docs/design/pcapng-metadata.md`.

### Security
- SRTP auth-tag verification now uses a constant-time comparison, instead of
  `==`.
  - The API/MCP token check shares it.

  - That closes a MAC timing side channel.
- SRTP session-key derivation now uses the real
  [RFC 3711 section 4.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3.1) AES-CM KDF, instead of an HMAC stand-in.
  - The RFC 3711 Appendix B.3 test vectors validate it.
  - So the auth-tag verifier interoperates with standard SRTP.
  - Verification also tries the first two ROC epochs (~131072 packets),
    rather than assuming ROC 0.
  - Long sessions still need stateful ROC tracking.
- SRTP key material is no longer exposed.
  - `SrtpKeyMaterial` has a hand-written `Debug` that redacts the master
    key/salt.
  - The keys are now always wiped on drop.
    - The zeroizing `Drop` was previously gated behind the `tls` feature.
    - So non-tls builds left keys in freed heap.
- SRTP key-parsing error messages no longer echo the candidate base64 key/salt
  bytes.
  - That covers SDP `a=crypto` and the manual key file.
  - They report only the length.
- New `SrtpRocTracker` verifies SRTP auth tags with stateful per-SSRC rollover
  tracking ([RFC 3711 section 3.3.1](https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.1) index estimation).
  - So streams longer than 65536 packets verify correctly.
  - They no longer rely on the stateless two-epoch guess.
- User resolution (`--user` / privilege drop) now uses the reentrant
  `getpwnam_r`, instead of `getpwnam`.
  - The older call returns a pointer
 into a shared static buffer.
  - A concurrent lookup on another thread can overwrite it mid-read.
  - That data race surfaced as a flaky `nobody`-resolution test.
- TLS 1.2 CBC records are no longer decrypted.
  - Those suites are MAC-then-encrypt.
  - The record MAC was not verified.
  - So a crafted capture could inject forged "decrypted" SIP.
  - The decryptor now declines CBC, and emits nothing.
  - It no longer surfaces unauthenticated plaintext.
  - This does not affect AEAD suites (AES-GCM).
    - `ring` authenticates them on decrypt.
    - They remain the supported path.
- Manual name mappings are now persisted atomically.
  - It writes a temp file in the same directory, then renames it.
  - So an interrupted or failing write can no longer truncate the operator's
    names file.
  - A symlink at the destination is replaced, rather than written through.
- The REST API now refuses to start on a non-loopback bind when no
  authentication is configured.
  - That matches the MCP HTTP transport.
  - It no longer serves an open, unauthenticated read API.
  - Bind `127.0.0.1`, or configure `--api-key` / `--api-signing-key`.
- Manual names are validated (`is_valid_name`) before they reach the
  hosts-format file.
  - So a name containing a newline / tab / control char can no longer inject a
    second host record on round-trip.
  - The in-TUI `N` dialog rejects such names.
  - The serializer skips them, as defense in depth.
- The API and MCP HTTP servers now cap request body size.
- The REST API applies a per-request timeout.
  - So a slow or oversized client cannot pin a connection slot.
- pcapng metadata reading and `--strip-secrets` now reject files above a 2 GiB
  in-memory cap.
  - They no longer risk an OOM on a hostile multi-GB "pcapng".

### Fixed
- Timestamp conversion no longer overflows on a crafted capture/HEP packet.
  - A `tv_usec`/`TS_USEC` outside `[0, 1_000_000)` is clamped before the
    µs→ns multiply.
  - That multiply previously panicked in debug/test builds
    (overflow-checked).
  - It wrapped silently in release.
- File-open browser: when a directory can't be read, it now shows the reason
  and a "run without sudo" hint.
  - It used to show an empty list.
  - The most common cause: sipnab was started with `sudo` and dropped
    privileges to an unprivileged user.
  - That user can't read a `0700` home directory.
- The embedded git commit now refreshes reliably on new commits.
  - The build script watches the resolved `HEAD` ref and `packed-refs`.
- The `-dirty` marker reflects only tracked changes.
  - Untracked scratch paths no longer mark a build dirty.
  - Examples: a local `harness/`, or generated `website/public/`.

## [0.4.2] - 2026-06-13

### Added
- Debian/Ubuntu `.deb` packages for amd64 and arm64.
  - Also fully-static musl tarballs for both architectures.
- Build-time audio include/exclude option for release binaries.
  - gnu/macOS ship audio.
  - musl stays static, no-audio.
- Standards-based quality metrics section on the website (ITU-T G.107 /
  RFC 3550).

### Fixed
- Release pipeline now builds all six targets (Linux gnu/musl + macOS,
  x86_64/aarch64).
  - That includes ALSA build deps and aarch64-musl static libpcap.

## [0.4.1] - 2026-06-12

Not released.

- There is no `v0.4.1` tag and no GitHub release for this version.
- These changes first shipped in 0.4.2.

(Version 0.4.0 was skipped.

- Its tag name was consumed, and then invalidated by an immutable-release
  deletion during the release process.
- No 0.4.0 artifacts were ever published.)

Hardening, performance, and maintainability pass.

- A four-dimension project analysis drove it: maintainability,
  survivability, performance, usability.
- The roadmap and per-item status are in `TODO.md`.

### Added
- Feature-combination CI matrix.
  - Each reduced feature set is compiled with its tests:
    - `native`,
    - `tls`,
    - `api`,
    - `mcp`,
    - `hep`,
    - combinations,
    - and `wasm` lib-only.
  - The documented headless recipe runs the full suite.
  - Fixed the cfg-gating rot this exposed.
    - 7 of 8 reduced combos no longer built their test code.
- HEP listener idle-stall detection.
  - A dead UDP sender produces no error.
  - So sipnab logs one rate-limited warning when no packets arrive for 30 s.
  - It logs one recovery line when traffic resumes.
- `DialogStore::compact_idle`: dialogs idle >10 min keep only their last 20
  messages.
  - That bounds long-run memory.
  - It is wired into the periodic sweeps, with a lifetime eviction counter.
- `PcapWriter::finish()`: flushes buffered output at end of capture, and
  reports the error.
  - Previously a deferred ENOSPC was discarded in `Drop`.
  - That silently truncated the output file, with exit code 0.
- Scanner-kill worker health reporting.
  - A dead worker thread now logs a one-time error.
  - It latches `defense_disabled()`.
  - It no longer silently drops every kill request.
- Invalid pcap timestamps are counted (`INVALID_PCAP_TIMESTAMPS`) and warned
  about.
  - They are no longer silently replaced with the wall clock.
  - A corrupt `tv_usec` no longer overflows in debug builds.
- Structured `sipnab::Error` (thiserror) across the library surface,
  replacing `Result<_, String>`. It covers:
  - config loading/validation,
  - CIDR,
  - alert rules,
  - bind addresses,
  - and CLI validation.
- `sipnab::pipeline`: the per-packet protocol-routing core.
  - It is extracted from `main.rs` as a testable library API.
- Store-layer criterion benchmarks (`store_bench`), and a full-decap
  benchmark.
  - So per-packet costs are measured rather than asserted.
- Filter-DSL parse errors now render:
  - the expression, with a caret at the failing position,
  - a quoting hint for the classic `method == INVITE` mistake,
  - the operator list,
  - and a docs pointer.
- Docs:
  - `docs/examples.md` cookbook (19 recipes),
  - `docs/output-formats.md` (NDJSON schema + jq recipes),
  - `docs/mcp-setup.md` (token bootstrap, systemd unit, troubleshooting),
  - `contrib/sipnabrc.example` (validated by a test against the real config
    loader),
  - and `docs/internals/zero-copy-payloads.md` (design + honest
    measurements).
- Doc-wide drift guard.
  - A test extracts every `--flag` mentioned across all ten user-facing
    markdown files.
  - It asserts each exists in the CLI.
  - README no longer advertises the five filter-DSL aliases as standalone
    flags.
- Build-time warning when the default `audio` feature is enabled for a Linux
  target.
  - It names the libasound2 runtime dependency and the headless build recipe.
- "F1 Help" advertised in the call-list f-key bar at every terminal width.
  - The help overlay was undiscoverable once calls appeared.
- Rustdoc on every public item, enforced with `#![warn(missing_docs)]`.

### Changed
- Zero-copy packet payloads.
  - `Packet.data` and `ParsedPacket.payload` are refcounted `bytes::Bytes`.
  - Payloads are slice views of the captured frame.
  - `SipMessage.raw`/`.body` share the same buffer via `parse_sip_bytes`.
  - `SipMessage::clone` (dialog-store insertion) no longer copies message
    bytes.
  - Measured honestly: cost-neutral at typical packet sizes.
    - The copies it removes were already ~15 ns.
  - Shipped for:
    - large-payload behavior,
    - allocator pressure,
    - and the structural simplification.
  - See `docs/internals/zero-copy-payloads.md`.
- `src/tui/mod.rs` (5,278 lines) split into `theme.rs`, `render.rs`,
  `events.rs`, `save.rs`.
  - State/App/entry point remain.
  - Pure code motion.
  - All TUI state tests and snapshots unchanged.
- Synthetic-packet construction moved from the TUI to `output::synthetic`.
  - That removes a TUI→capture layering violation.
- Dialog-store and reassembler eviction is batched (max(1, cap/100) per O(n)
  pass).
  - Consider a unique-Call-ID or fragment flood at capacity.
  - Per-insert cost drops ~50x.
  - The per-fragment warn! log flood becomes one summary line per batch.
  - Stores may sit up to one batch below the cap.
  - The cap remains a hard upper bound.
- Audio payload buffering is disabled in batch mode.
  - Nothing there can read it.
  - TUI on-demand WAV export/playback is unchanged.
- Test suites no longer use fixed sleeps.
  - Deadline polling replaces the 13 timing-dependent waits in the security
    and process-isolation tests.

### Fixed
- Retransmission detection is O(1), via a per-dialog seen-CSeq set.
  - ~25x faster per in-dialog message.
  - It survives message compaction.
  - The previous stored-message scan re-parsed every CSeq header.
  - It forgot history once messages were capped or compacted.
- RTCP report matching is O(1), via an SSRC index (~10x at 1000 streams).
  - It preserves first-match insertion-order semantics across eviction.
- Dialog lookup no longer allocates a Call-ID `String` per message.
- `--filter`/`--json`/`--no-cli-print` help text documents:
  - alias acceptance,
  - NDJSON,
  - and summary-only usage.

### Analysis notes
- Several externally-reported findings were verified as invalid.
- `TODO.md` records them with evidence:
  - the multiple-stream-store-locks claim,
  - HEP cumulative-memory exhaustion,
  - the unwrap-density audit (all flagged unwraps are in test code),
  - and the projected 20-30% hot-path win from payload copies (refuted by A/B
    measurement).

## [0.3.2] - 2026-05-05

### Added
- `--filter` now accepts diagnostic alias names directly:
  - `codec-asym`,
  - `ptime-asym`,
  - `payload-asym`,
  - `duration-asym`,
  - `late-media`,
  - plus the five existing `--problems`/`--slow-setup`/`--short-calls`/
    `--one-way`/
    `--nat-issues` aliases.
  - Raw DSL expressions still parse as before.
  - Alias resolution is tried first, and falls back to the parser.
- `--no-cli-print` flag: suppress per-message CLI output.
  - So only the post-capture summary (`--report` / `--call-report`) reaches
    stdout.
- `--version` now lists the Cargo features compiled into the binary.
  - Example:
    `sipnab 0.3.2 (abc12345) features: native,tui,audio,tls,hep,api,mcp,mcp-http`.
  - That makes it trivial to confirm a server build was produced with the
    expected feature set.
    - For example, that `mcp-http` is present.

### Changed
- Documentation refreshed for the three flag changes above:
  - filter-DSL reference,
  - CLI reference,
  - install verification,
  - cookbook recipes "Find why a call sounds bad in one direction only" and
    "Generate a call report (text / Markdown / JSON)".

- **MCP server mode (Phase 8).**
  - Run sipnab as a Model Context Protocol server.
  - So an AI agent, such as Claude Code or Claude Desktop, can drive read-only
    analysis.
  - Two transports:
    - `--mcp` (stdio, requires `mcp` feature) for local agents.
    - `--mcp --mcp-transport http` (requires `mcp-http` feature) for remote
      agents.
      - Bearer-token auth via `--mcp-token` / `--mcp-token-file` /
        `SIPNAB_MCP_TOKEN`.
      - Non-loopback binds without a token are refused at startup.
- `--mcp-bind`, `--mcp-token`, `--mcp-token-file`, `--mcp-allowed-host` CLI
  flags for the HTTP transport.
  - `--mcp-allowed-host <HOST>` extends rmcp's DNS-rebind allowlist.
    - The default is `localhost`/`127.0.0.1`/`::1`.
  - So clients connecting via the public hostname or IP aren't rejected.
- Eleven read-only MCP tools:
  - `list_dialogs`,
  - `get_dialog_report`,
  - `find_problems`,
  - `get_dialog`,
  - `get_message`,
  - `render_ladder`,
  - `rtp_stats`,
  - `search_messages`,
  - `tail_dialogs`,
  - `security_findings`,
  - `stats`.
  - `HARD_LIMIT = 1000` per call bounds all of them.
- A new in-memory `FindingsHistory` ring buffer backs `security_findings`.
  - The default is 1000 entries.
  - So recent scanner / fraud / digest-leak / reg-flood alerts can be queried
    after the fact.
- Five per-call asymmetry diagnostic signals (Phase 8.7), with matching
  filter-DSL fields and aliases:
  - `codec_asymmetry` / `codec-asym`
    - A/B legs negotiated different codecs.
  - `ptime_asymmetry` / `ptime-asym`
    - Different packetization intervals.
  - `payload_asymmetry` / `payload-asym`
    - Dynamic PT mismatch with matching codec.
  - `duration_asymmetry` / `duration-asym`
    - Materially shorter media on one leg.
  - `late_media` / `late-media`
    - RTP starts noticeably after the answering 200 OK.
- Interactive file-open browser for loading pcaps:
  - directory listing with pcap filter,
  - typed narrowing,
  - manual-path mode,
  - and selection state.
- `contrib/observability/`
  - A Docker Compose stack: Prometheus + OTel Collector + Tempo + Grafana.
  - Plus a sample `sipnab-hep.service` systemd unit.
  - It runs identically on a Mac dev box and on a dedicated capture host.
  - Switch via `SIPNAB_HOST` in `.env`.
- `scripts/deploy-website.sh`
  - An environment-agnostic Zola build + rsync helper for static-hosting
    deploys (`DEPLOY_HOST` env var).

### Changed
- Logging facade migrated to `tracing` (Phase 8.0b).
  - `tracing` is now unconditional.
  - `tracing-subscriber` is gated under `native`.
  - The `--mcp` stdio path requires `--quiet` (or no other stdout-writing
    flags).
    - So log lines on stdout do not clobber JSON-RPC.
- End-of-capture summary now distinguishes RTP packets from RTP streams.
  - It reports `N RTP packets across M streams`, instead of conflating the
    two.
- "No SIP traffic found" guidance softened to a media-only notice when RTP was
  successfully parsed.
  - So media-only pcaps no longer look like parse failures.
- Documentation refresh on www.sipnab.com:
  - new MCP page,
  - new Enabling MCP / Runtime Dependencies / Cross-glibc sections in the
    install guide,
  - full feature-flag table now matches `Cargo.toml`,
  - homepage feature row for MCP,
  - REST-API ↔ MCP cross-reference.

### Fixed
- **`--hep-listen` was silently dropping every received packet.**
  - The listener built a `Packet` with `link_type = DLT_RAW`, plus
    payload-only data (no IP/UDP headers).
  - The parser then mis-read SIP body bytes as IP headers.
  - `processor.process()` swallowed the resulting parse errors.
  - The fix has two parts:
    - `PreParsed` metadata on `Packet` (src/dst addr+port, IP protocol),
    - and a short-circuit in `parse_packet` that uses the metadata directly
      when present.
  - The HEP listener now passes addressing through unchanged.
  - Verified end-to-end with synthetic HEP injection.
  - Dialogs and metrics now populate.
- `cargo build --no-default-features` no longer fails with 32 errors.
  - The `privilege`, `process_isolation`, and `signals` modules were gated
    only on `not(target_arch = "wasm32")`.
  - But each pulls a dependency (`libc`, `crossbeam-channel`) that's only
    present under the `native` feature.
  - The fixes:
    - added `feature = "native"` to those gates,
    - set `required-features = ["native"]` on both `[[bin]]` entries,
    - made `hep = ["native"]` (was `[]`),
    - and added `serde` to `chrono`'s feature list, so `--features api`
      compiles.
  - These now all build standalone with `--no-default-features`:
    - `--features hep`,
    - `--features audio`,
    - `--features mcp`,
    - `--features mcp-http`,
    - `--features tls`,
    - and `--features api`.
- Audio playback init no longer corrupts the TUI on hosts without a usable
  audio device.
  - Examples: Tegra/Jetson Ubuntu, headless.
  - libasound stderr is redirected to `/dev/null` during device open.
  - A failed init is cached.
  - So repeated `P` presses don't retry and re-spam the terminal.
- Failed audio init now surfaces an actionable message.
  - It suggests `F2 Save WAV` as an offline alternative.
- The bundled `contrib/observability/` Grafana dashboard and Prometheus alert
  rules now reference correct metric names:
  - `sipnab_mos_bucket` (was `sipnab_rtp_mos_bucket`),
  - `sum(sipnab_dialogs_total{state=~
    "trying|ringing|incall"})` for the active-dialog gauge.
    - It was `sipnab_active_dialogs`, which doesn't exist.
- Compiler/clippy warnings:
  - silenced `function_casts_as_integer` in signal handlers,
  - resolved all warnings in tests.

## [0.3.1] - 2026-04-14

Not released.

- There is no `v0.3.1` tag and no GitHub release for this version.
- These changes first shipped in 0.3.2.

### Changed
- Timestamp column redesigned with three diagnostic modes:
  - absolute (`HH:MM:SS.mmm`),
  - delta from previous message,
  - delta from first message.
- Delta timestamps are color-coded by latency:
  - green <100ms,
  - yellow <1s,
  - red <5s,
  - bold red >5s.
- Timestamp column widened from 10 to 13 characters, for millisecond
  precision.
- Absolute timestamps now show milliseconds (`HH:MM:SS.mmm`).
- Help screen (`F1`) rewritten with a comprehensive per-view keybinding
  reference.
- Man page updated with a TUI keybindings section.

### Added
- `docs/keybindings.md` -- full TUI keyboard shortcut reference
- README TUI section describing the terminal viewer-compatible features

## [0.3.0] - 2026-04-10

### Added
- Complete SIP/RTP capture, analysis, and security tool
- Zero-copy SIP parser with compact header support and header folding
- First-class RTP stream tracking with jitter, loss, MOS (E-model G.107)
- Interactive TUI: call list, stream list, ladder diagram, raw message viewer
- Filter DSL with 25 fields, 7 operators, and diagnostic aliases
  - Now 30 fields as of [Unreleased].
- Security: scanner detection, toll fraud, digest leak, registration flood
- REST API with bearer auth, rate limiting, Prometheus metrics
- TLS decryption via SSLKEYLOGFILE (ring crypto backend)
- SRTP auth verification (HMAC-SHA1)
- HEP v2/v3 protocol support
- WebSocket frame unwrapping for SIP-over-WS
- VoIP diagnosis: PDD/timing, one-way audio, NAT mismatch, SDP timeline
- STIR/SHAKEN Identity header parsing (JWT decode, attestation A/B/C)
- DTMF extraction (RFC 4733 telephone-event)
- Call diagnosis reports (text, JSON, Markdown)
- Privilege separation (setuid after device open)
- Docker, systemd, fail2ban, Grafana, Prometheus configs
- 5 fuzz targets (SIP, SDP, RTP, HEP, filter DSL)
- TUI automated testing (snapshots, state machine, PTY)

## [0.2.0-beta] - 2026-04-10

### Added
- Interactive TUI (ratatui + crossterm)
- Security detection features
- Advanced RTP analysis and Prometheus metrics
- REST API daemon mode

## [0.1.0-alpha] - 2026-04-09

### Added
- CLI mode with SIP/RTP analysis pipeline
- Capture engine with pcap file/live device support
- Dialog tracking with timing and SDP timeline
- JSON/NDJSON output, call reports, hexdump
- Filter DSL and regex matchers
