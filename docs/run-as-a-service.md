# Run sipnab as a service

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use this page to keep sipnab running under systemd on a Linux server: a capture
that survives a reboot and an SSH disconnect, or a listener that other tools
reach over the network.

It covers:

- the unit the `.deb` and `.rpm` packages install, and how to change it;
- a unit of your own, for an install from the installer or a tarball;
- where the log goes, and what `--syslog` sends;
- what each signal does, and how a change to the configuration takes effect;
- where a crash report goes under a service;
- rotating the audit and provenance files;
- reading a service that does not start;
- checking that a running service is healthy.

Every output on this page comes from sipnab 0.5.232 from the arm64 `.deb`,
installed with `apt` on Debian 13 with systemd 257, in a lab run of
2026-11-03, unless a section says otherwise. Its logs are not published.

## Before you start

- **A Linux host with systemd.** macOS and other platforms are not covered here.
- **sipnab installed.** See [Installing sipnab](install.md). The `.deb` and
  `.rpm` packages install the unit and create the `sipnab` user. The installer
  and the tarballs install the binary only.
- **Nothing to change on any other system** for a capture of the host's own
  interfaces. A HEP listener needs one change on the other system, the SIP
  server: point its HEP tracing at the listener. See [Wire HEP from your SIP stack to a central
  sipnab](recipes-collect.md#wire-hep-from-your-sip-stack-to-a-central-sipnab).
- **A firewall rule** for any port you bind to a routable address. A unit that
  binds only `127.0.0.1` needs none.

## Start the packaged unit

The `.deb` and `.rpm` packages install `sipnab.service` and leave it stopped.
It runs:

```text
/usr/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
  --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem
```

- `-N -d any` captures on every interface, headless.
- `--no-cli-print` keeps the per-message stream out of the journal.
- `--syslog` sends security alerts to syslog. See [Where the log goes](#where-the-log-goes).
- `--metrics 127.0.0.1:9090` serves Prometheus metrics on loopback, over
  HTTPS with the certificate the next item makes.
- Before the first start, `ExecStartPre=` makes `cert.pem`, `key.pem` and
  `ca.pem` in `/etc/sipnab/tls` with `sipnab cert create`, for `localhost`, `127.0.0.1` and `::1`,
  valid for ten years. It leaves files that are there as they are, so put your
  own certificate there to use it. Clients trust `ca.pem`.
- The unit runs as the `sipnab` user, with `CAP_NET_RAW` and `CAP_NET_ADMIN`
  as ambient capabilities. Nothing in it runs as root.
- It may write only to `/var/lib/sipnab` (`StateDirectory=sipnab`, mode 0700).

Enable it and start it:

```bash
sudo systemctl enable --now sipnab
```

### Check it worked

Ask systemd for its state:

```bash
systemctl status sipnab --no-pager
```

```text
● sipnab.service - sipnab SIP/RTP capture and analysis daemon
     Loaded: loaded (/usr/lib/systemd/system/sipnab.service; enabled; preset: enabled)
     Active: active (running) since Tue 2026-11-03 14:34:43 UTC; 3s ago
   Main PID: 218 (sipnab)
     CGroup: /system.slice/sipnab.service
             └─218 /usr/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
               --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem
```

Read its startup lines. The first line, the generated capture filter, is long
and left out here:

```bash
journalctl -u sipnab --no-pager -o cat
```

```text
INFO sipnab::capture::live: Capturing on 'any' (link_type=113, snaplen=65535)
INFO sipnab::security::alerting: Syslog output enabled (facility=LOCAL0)
INFO sipnab::output::prometheus_server: Prometheus metrics server listening on 127.0.0.1:9090
```

Scrape the metrics endpoint:

```bash
curl --cacert /etc/sipnab/tls/ca.pem -s https://127.0.0.1:9090/metrics | head -3
```

```text
# HELP sipnab_dialogs_total SIP dialogs that reached each end state since the start
# TYPE sipnab_dialogs_total counter
sipnab_dialogs_total{state="canceled"} 0
```

Confirm it runs as `sipnab` and has given its capabilities up once the
capture opened:

```bash
# Run all of these, in order.
ps -o user=,args= -C sipnab
grep -h CapEff /proc/"$(pgrep -x sipnab)"/task/*/status | sort -u
```

```text
sipnab   /usr/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
  --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem
CapEff:	0000000000000000
```

The unit grants `CAP_NET_RAW` and `CAP_NET_ADMIN` to open the device. Each
thread empties its capability sets once the capture is open.

Prometheus also listens on port 9090 by default. On a host that runs both,
move one of them, for example with `--metrics 127.0.0.1:9100` in a drop-in.

## Change the packaged unit with a drop-in

A package upgrade replaces `/usr/lib/systemd/system/sipnab.service`. Put your
changes in a drop-in, which the upgrade leaves alone. A drop-in that changes the
command clears `ExecStart=` first, then gives the whole new command.

This drop-in turns on the REST API on every address. sipnab refuses a routable
`--api` with no credential, so the signing key comes from a file that only root
reads. systemd reads that file before it starts sipnab, so the key never
appears in the process list.

- Write the signing key. The `.rpm` creates no `/etc/sipnab`, so make the
  directory first:

  ```bash
  # Run all of these, in order.
  sudo install -d /etc/sipnab
  sudo sh -c 'umask 077; printf "SIPNAB_API_SIGNING_KEY=%s\n" "$(openssl rand -hex 32)" > /etc/sipnab/api.env'
  ```

- Create the drop-in. `sudo systemctl edit sipnab` writes the same lines to
  a drop-in named `override.conf`, through an editor:

  ```bash
  # Run all of these, in order.
  sudo mkdir -p /etc/systemd/system/sipnab.service.d
  sudo tee /etc/systemd/system/sipnab.service.d/api.conf >/dev/null <<'EOF'
  [Service]
  EnvironmentFile=/etc/sipnab/api.env
  ExecStart=
  ExecStart=/usr/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
    --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem \
      --api 0.0.0.0:8443 --api-allowed-host capture01.example.net \
      --api-tls-cert /etc/sipnab/api/cert.pem --api-tls-key /etc/sipnab/api/key.pem
  EOF
  ```

  sipnab does not start on an address other than loopback without a
  certificate. [Make a certificate](auth.md#make-a-certificate) makes one that
  names `capture01.example.net`.

- Load it and restart:

  ```bash
  # Run all of these, in order.
  sudo systemctl daemon-reload
  sudo systemctl restart sipnab
  ```

Check it: mint a token from the same key, then ask for the statistics with
and without it.

```bash
# Run all of these, in order.
TOKEN="$(sudo sh -c 'set -a; . /etc/sipnab/api.env; sipnab --mint-token')"
SIPNAB="--cacert /etc/sipnab/api/ca.pem --resolve capture01.example.net:8443:127.0.0.1"
curl -s -o /dev/null -w '%{http_code}\n' $SIPNAB https://capture01.example.net:8443/v1/stats
curl -s -o /dev/null -w '%{http_code}\n' $SIPNAB -H "Authorization: Bearer $TOKEN" https://capture01.example.net:8443/v1/stats
```

```text
401
200
```

[Bearer-token authentication](auth.md#use-a-token) covers token lifetimes, scopes and
revocation. [Secure every listener](auth.md#secure-every-listener) does the
same for MCP, metrics and HEP.

## Write a unit of your own

The installer puts the program in `/usr/local/bin`, with the audio plugin
beside it when the build has one. It creates no unit and no user. Give the service its own user and grant the capabilities in the
unit.

- Create the user:

  ```bash
  sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin sipnab
  ```

- Write the unit. It is the packaged unit with the path changed:

  ```bash
  sudo tee /etc/systemd/system/sipnab.service >/dev/null <<'EOF'
  [Unit]
  Description=sipnab SIP/RTP capture and analysis daemon
  Documentation=https://sipnab.com
  After=network-online.target
  Wants=network-online.target

  [Service]
  Type=simple
  ExecStart=/usr/local/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
    --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem
  ExecStartPre=+/bin/sh -ec 'test -e /etc/sipnab/tls/key.pem || { /usr/local/bin/sipnab cert create --days 3650 --dir /etc/sipnab/tls && chgrp sipnab /etc/sipnab/tls/key.pem && chmod 640 /etc/sipnab/tls/key.pem; }'
  User=sipnab
  Group=sipnab
  AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
  CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
  NoNewPrivileges=true
  ProtectSystem=strict
  ProtectHome=true
  PrivateTmp=true
  StateDirectory=sipnab
  StateDirectoryMode=0700
  LimitNOFILE=65535
  LimitMEMLOCK=infinity
  Restart=on-failure
  RestartSec=5
  RestartPreventExitStatus=4

  [Install]
  WantedBy=multi-user.target
  EOF
  ```

- Start it:

  ```bash
  # Run all of these, in order.
  sudo systemctl daemon-reload
  sudo systemctl enable --now sipnab
  ```

Then run the checks in [Check it worked](#check-it-worked).

Two rules decide whether such a unit can capture and read its files:

- **Grant capture in the unit, with `AmbientCapabilities=`, not with
  `setcap`.** `NoNewPrivileges=true` stops a file capability taking effect when
  systemd starts the binary. A unit with `NoNewPrivileges=true`, `User=sipnab`
  and `setcap cap_net_raw+ep` on the binary fails to capture:

  ```text
  Permission denied on 'any'. This process runs with NoNewPrivs set (systemd NoNewPrivileges=yes, or a container started with no-new-privileges), so the kernel ignores file capabilities and set-user-ID: sipnab --setup-caps, setcap and sudo cannot take effect. Grant the capabilities to the process instead:
  sipnab.service: Main process exited, code=exited, status=1/FAILURE
  ```

  Add the `AmbientCapabilities=` and `CapabilityBoundingSet=` lines the
  message names. A unit whose `CapabilityBoundingSet=` leaves out
  `CAP_NET_RAW` gets `CAP_NET_RAW is not in this process's capability
  bounding set` instead. Add it to that line.
- **Every file the unit names must be readable by the unit's user.** sipnab
  reads token, key and certificate files as `sipnab`, not as root. A token file
  that root owns with mode 0600 stops the run with exit status 2:

  ```text
  --mcp-token-file '/etc/sipnab/mcp.token': Permission denied (os error 13)
  sipnab.service: Main process exited, code=exited, status=2/INVALIDARGUMENT
  ```

  Give the group read access and keep everyone else out:

  ```bash
  # Run all of these, in order.
  sudo chown root:sipnab /etc/sipnab/mcp.token
  sudo chmod 640 /etc/sipnab/mcp.token
  ```

  A file systemd reads itself, such as an `EnvironmentFile=`, can stay
  `root:root` mode 0600.
- **No secret file may be open to every user.** sipnab refuses a key, token
  or key-log file every user can write, whoever owns it, and one of its own
  every user can read, whichever flag names it. Group access is never
  refused, so `root:sipnab 0640` works, and a file another user owns is
  otherwise read whatever its mode:

  ```text
  --mcp-token-file '/etc/sipnab/mcp.token': the file can be read by every user (mode 0644); chmod o-r it
  ```

  It refuses a config file every user can write, and warns about one its group
  can write.

To confine the process further, sipnab has a Landlock file sandbox
(`--sandbox`) and a seccomp filter (`--seccomp`). Their reference rows are in
the [Security section of the CLI reference](cli-reference.md#security).

## Where the log goes

- **sipnab writes its log to stderr.** systemd puts stderr in the journal, so
  `journalctl -u sipnab` shows it.
- **`SIPNAB_LOG` sets the level.** It takes `error`, `warn`, `info`, `debug`,
  `trace`, or a filter such as `sipnab::capture=debug`. A headless run logs at
  `info` when the variable is unset, and at `warn` with `--quiet`.
- **`--syslog` sends security alerts, not the log.** Each alert goes to syslog
  with facility `local0`, priority `warning`, and the identifier `sipnab`:

  ```text
  facility=local0 identifier=sipnab priority=4 [ALERT] scanner src=127.0.0.1 method="REGISTER" ua="friendly-scanner" detection=ua_pattern
  ```

  The alert also appears in the log on stderr. Every detector is off by
  default and the packaged unit names none, so it sends no alert until a
  drop-in or `sipnab.toml` turns one on.
- **sipnab colors its log lines only when stderr is a terminal.** Under
  systemd stderr is the journal, not a terminal, so the journal stores plain
  text and `journalctl -o cat` shows no escape sequences. The same holds for
  `docker logs` and for a pipe such as `sipnab -N -I x.pcap 2>&1 | cat`. On
  a terminal, a non-empty `NO_COLOR` turns the color off. `--color` and
  `[display] color` set the SIP message lines on stdout, not the log.

  To check, look for an escape byte in the unit's recent log:

  ```bash
  journalctl -u sipnab -n 50 -o cat | grep -c $'\x1b'
  ```

  The count is `0`. A non-zero count means sipnab 0.5.244 or earlier. Set
  `Environment=NO_COLOR=1` in the unit to turn the color off there.

## Stop, rotate and reconfigure

sipnab handles four signals:

| Signal | What sipnab does |
|---|---|
| `SIGTERM` (`systemctl stop`) | Stops capturing, writes what it captured before the signal to the `-O` file, for at most three seconds, closes the file, prints the end-of-run summary, and exits 0. A second signal, 200 ms or more after the first, ends the writing at once. |
| `SIGINT` (Ctrl-C) | The same as `SIGTERM`. |
| `SIGHUP` | The same stop as `SIGTERM`, then exits 129. |
| `SIGUSR1` | Closes the open `-O` file and starts the next. |

A stop under systemd ends with lines such as these:

```text
INFO sipnab::capture::live: Live capture on 'any' finished: 0 packets, no drops
INFO sipnab::app::batch: sipnab: 0 packets captured, 0 SIP messages, 0 RTP packets across 0 streams
sipnab.service: Deactivated successfully.
```

**`SIGHUP` restarts the service.** sipnab stops as it does for `SIGTERM`, with
the flush and the summary, and exits 129 (128 + 1, the status a shell reports
for a process `SIGHUP` ended). systemd counts a non-zero exit as a failure, so
the packaged unit's `Restart=on-failure` starts sipnab again after
`RestartSec=5`:

```bash
# Run all of these, in order.
sudo kill -HUP "$(systemctl show -p MainPID --value sipnab)"
sleep 7
systemctl show -p ActiveState,NRestarts sipnab
journalctl -u sipnab -n 5 -o cat
```

```text
ActiveState=active
NRestarts=1
sipnab.service: Main process exited, code=exited, status=129/n/a
sipnab.service: Scheduled restart job, restart counter is at 1.
```

`SIGHUP` does not reload the configuration in place. A root start reads its
key files and looks up the `--user` account before it drops privileges, and
the process it drops to cannot read them again. The restart reads everything
afresh. 0.5.233 and earlier did not handle `SIGHUP`: it ended the process with
no summary and no flush, systemd recorded `Result=success`, and the service
stayed down.

The terminal interface stops on the same signals, leaves the alternate
screen, and exits with the same status. When its terminal goes away (you
close the window, the SSH session drops, or something kills the tmux server),
sipnab stops as it does for `SIGHUP` and exits 129, whether or not the
signal arrives. 0.5.234 did not: such a TUI kept running and using CPU
until `SIGKILL` ended it. The TUI of 0.5.234 also kept running after
`SIGTERM`, `SIGINT` and `SIGHUP`, and that of 0.5.233 and earlier after
`SIGTERM` and `SIGINT`.

A run that reads one terminal and draws on another (standard output
redirected to a second terminal) stops the same way and exits 129 when
either of the two goes away.

A run that waits for input stops on the same signals, with the same status:
`--vcon-fetch -` while it waits for its uuid list on standard input, and the
archive password prompt. 0.5.234 and earlier: `--vcon-fetch -` waited for the
end of standard input and ignored all three signals, and a signal at the
archive password prompt exited 130. sipnab refuses a FIFO, a pipe or a device
given to `-I` (`-I /dev/stdin`, for example) at startup. In 0.5.234 and earlier,
such an input never worked, and the run could wait on it with all three
signals ignored.

The packaged unit has no `ExecReload=`, so `systemctl reload`
refuses:

```text
Failed to reload sipnab.service: Job type reload is not applicable for unit sipnab.service.
```

**A configuration change takes effect at the next start.** sipnab reads
`sipnab.toml` once, at startup, and reads its flags once. After you edit the
file or a drop-in, restart:

```bash
# Run all of these, in order.
sudo systemctl daemon-reload
sudo systemctl restart sipnab
```

A restart starts a new capture: sipnab no longer holds the dialogs, streams
and findings of the previous one. Two files sipnab does re-read while it runs: a token revocation list
(`--api-revoked-file`, `--mcp-revoked-file`), when its modification time
changes, and a key log named by `--keylog` with `--keylog-watch`.

### Rotate a capture file on demand

`SIGUSR1` closes the current `-O` file and starts the next, numbered after the
first. In this run, sipnab wrote three packets, received `SIGUSR1`, wrote two,
received it again, and wrote one:

```bash
sudo kill -USR1 "$(pgrep -x sipnab)"
```

```text
INFO sipnab::capture::writer: Writing packets to '/root/cap/sip.pcap' (pcap, mode=raw)
INFO sipnab::capture::writer: Rotating output to '/root/cap/sip_00001.pcap' (seq=1, wrote 867 bytes in 2.035899678s)
INFO sipnab::capture::writer: Rotating output to '/root/cap/sip_00002.pcap' (seq=2, wrote 578 bytes in 2.027884822s)
```

- The new file opens within about a tenth of a second, also on an idle link.
  By then the file before it is complete.
  - Releases up to 0.5.301 waited for the next packet.
- A signal with nothing captured since the last one rotates too, and leaves a
  valid file with no packets. Up to 0.5.303, the signal does nothing before the
  first packet, because sipnab makes the first file only then.
- A captured packet is in the open file within about a tenth of a second.
  `--packet-buffered` writes each one as it arrives.
- [Record in a script](recipes-capture.md#record-in-a-script) shows how to rotate
  between the steps of a test.
- To rotate by size or time instead, use `--split filesize:N` or
  `--split duration:N`, and `--split-keep N` to delete the oldest files. See
  [Run a capture that stops on its own](recipes-capture.md#run-a-capture-that-stops-on-its-own).

## Keep crash reports

When sipnab panics it writes a crash report. Under the packaged unit the
report goes to `/var/lib/sipnab`, the unit's state directory, with no
configuration:

- The unit sets `StateDirectory=sipnab`. systemd creates `/var/lib/sipnab`,
  owned by the `sipnab` user, and exports its path as `$STATE_DIRECTORY`.
- With no `report_dir` set, sipnab writes reports to the first directory in
  `$STATE_DIRECTORY`. Outside a unit with a state directory it uses
  `$HOME/.local/state/sipnab`.

Prerequisites: a `.deb` or `.rpm` newer than 0.5.244, or a unit of your own
with `StateDirectory=`.

A panic under the unit then logs the file it wrote:

```text
crash report written to /var/lib/sipnab/sipnab-crash-20261103-143506-290-0.log
```

To keep reports somewhere else, set `report_dir` in `/etc/sipnab/sipnab.toml`
to a directory the `sipnab` user can write and the unit leaves writable, for
example a subdirectory of the state directory:

```toml
[crash]
report_dir = "/var/lib/sipnab/crash"
```

In 0.5.244 and earlier there was no such default. The service user's home is
`/nonexistent`, and `ProtectSystem=strict` makes the rest of the file system
read-only, so sipnab could not write the report:

```text
sipnab panicked at src/main.rs:297:9:
panic-selftest: intentional panic to verify crash handling
failed to write crash report: Read-only file system (os error 30)
sipnab.service: Main process exited, code=exited, status=101/n/a
```

The report's text still reached the journal. On those versions set
`report_dir = "/var/lib/sipnab"` in `[crash]` to keep the file.

To check this on your own unit, add `--panic-selftest` to a drop-in's
`ExecStart=` and set `Restart=no` in it, restart, read the journal, and then
remove the drop-in. `--help` does not list `--panic-selftest`: it panics as
soon as sipnab starts. [Send us a crash
report](troubleshoot-sipnab.md#send-us-a-crash-report) says what the report holds
and where to send it.

### How many crash reports sipnab keeps

A service that crashes and restarts writes one report per crash. Each time
sipnab writes a report, it removes its own older reports from the report
directory so that the newest 20 remain, the new one among them. The number is
`MAX_CRASH_REPORTS` (20) in the source, and no setting changes it. The
project chose 20, and a later release can change the number.

What sipnab removes, and what it leaves:

- It removes only regular files whose names have the exact form
  `sipnab-crash-YYYYMMDD-HHMMSS-<pid>-<n>.log`, the names it writes.
- It leaves every other file, every subdirectory and its contents, and any
  symbolic link, even one with a report's name.
- It keeps the newest by modification time. For reports with the same time,
  it compares the date, time, number and pid in their names.
- It never removes the report it just wrote, even when older reports carry a
  later time.

Prerequisites: sipnab 0.5.275 or newer. Nothing changes on other
systems.

Steps:

1. Copy a report you want to keep longer out of the report directory, for
   example into the issue you open for it.
2. Nothing else: the bound applies with no configuration, under the packaged
   unit and outside it.

Verify: put 25 old reports into an empty directory, crash sipnab into it with
`--panic-selftest`, and count what remains. This run, on 2026-12-18 with
sipnab 0.5.299, used a temporary directory, shown here as `DIR`:

```bash
# Run all of these, in order.
mkdir DIR/reports
for i in $(seq -w 1 25); do
  touch -d "2020-01-01 00:00:$i" DIR/reports/sipnab-crash-20200101-0000$i-100-0.log
done
printf '[crash]\nreport_dir = "DIR/reports"\n' > DIR/crash.toml
sipnab -f DIR/crash.toml --panic-selftest
ls DIR/reports | wc -l
ls -t DIR/reports | tail -1
```

```text
sipnab panicked at src/main.rs:455:9:
  | panic-selftest: intentional panic to verify crash handling
crash report written to DIR/reports/sipnab-crash-20261218-144321-3268135-0.log
20
sipnab-crash-20200101-000007-100-0.log
```

The `--panic-selftest` run exits 101. The 25 old reports and the new one made
26. sipnab removed the six oldest, seconds 01 to 06, and kept the new report
among the 20.

Troubleshoot:

- **More than 20 files remain.** The others do not have sipnab's report name
  form, for example a compressed `.log.gz` copy, or they are not regular
  files. sipnab does not remove them. Remove them yourself.
- **sipnab removed a report before you read it.** The directory held 20 newer
  ones. Copy a report elsewhere as soon as sipnab writes it.
- **sipnab removed no report.** sipnab did not write the new report: look for
  `failed to write crash report:` in the journal. sipnab prunes only after it
  writes a report, and it refuses a report directory that is a symbolic link
  or is world-writable without the sticky bit.

## Rotate the audit and provenance files

Four flags append one JSON line per event to a file and never truncate it:

- `--mcp-audit-file`: every MCP tool call;
- `--tui-audit-file`: every operator action in the terminal interface;
- `--evidence-out PATH`: every security finding that names a source;
- `--run-provenance-file`: one line per run, at startup.

The first three stay open for the whole run. Before each line, sipnab checks
that the path still names the file it holds open. When a rotation renamed or
deleted the file, sipnab opens the path again, creates the file if it is missing,
and writes the line there. It logs one line at `info`:
`reopened /var/log/sipnab/mcp-audit.jsonl after rotation`.

Prerequisites: `logrotate`, and a directory the service can write (below).

Rotate the files with the default `create` mode of `logrotate`, which renames the file
and lets the next line create a new one:

```text
/var/log/sipnab/*.jsonl {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    create 0600 sipnab sipnab
}
```

Save that as `/etc/logrotate.d/sipnab`. `ProtectSystem=strict` leaves the unit
no writable directory outside `/var/lib/sipnab`, so add `LogsDirectory=sipnab`
to a drop-in. systemd then creates `/var/log/sipnab` for the `sipnab` user. An
audit file in a directory the unit cannot write stops the run with exit
status 2:

```text
--mcp-audit-file /var/log/sipnab2/mcp-audit.jsonl: Read-only file system (os error 30). sipnab refuses to serve MCP without the audit trail it was asked for
```

To verify, make one tool call, rotate, and make a second call. This run was
`sipnab -N --mcp -I capture.pcap --mcp-audit-file DIR/mcp-audit.jsonl` over
stdio as an ordinary user, with the stanza above pointed at `DIR/*.jsonl` and
`create 0600` (an ordinary user cannot give the file to another owner). Between
the two calls it ran `logrotate -f -s DIR/state DIR/sipnab.logrotate`. `DIR`
stands for the test directory:

```text
-rw------- 158 mcp-audit.jsonl
-rw------- 158 mcp-audit.jsonl.1
--- mcp-audit.jsonl.1
{"args":"{}","caller":"stdio","elapsed_ms":0,"error":null,"id":"2","outcome":"ok","seq":1,"tool":"capture_status","ts":"2026-11-25T02:48:14.667077241+00:00"}
--- mcp-audit.jsonl
{"args":"{}","caller":"stdio","elapsed_ms":2,"error":null,"id":"3","outcome":"ok","seq":2,"tool":"capture_status","ts":"2026-11-25T02:48:14.804894064+00:00"}
```

With `SIPNAB_LOG=info` the same run logged the reopen:

```text
INFO serve_inner: sipnab::append_file: reopened DIR/mcp-audit.jsonl after rotation
```

- `seq` continues across the rotation, so the new file starts at `seq` 2 here,
  not at 1. A gap is still a gap: compare the last `seq` of the old file with
  the first of the new.
- `copytruncate` loses a record that sipnab writes between the copy and the
  truncation. The window is the time `logrotate` takes to copy the file.
- sipnab writes the provenance file once per run, at startup, so any rotation
  method works for it.

Troubleshoot:

- **New records still go to the rotated file.** The sipnab binary is older
  than this release; `sipnab --version` names it.
- **sipnab refuses a tool call after rotation.** The error names the path:
  `<path>: the file was rotated away and cannot be opened again: <error>`. The
  rotation removed the directory, or the service cannot write it; check `LogsDirectory=` and
  the directory's owner. The refused call still used its `seq`, so the trail
  shows the gap. The terminal interface keeps running and reports
  `AUDIT TRAIL INCOMPLETE: '<action>' was not recorded to <path> (<error>)`.
- **The new file has the wrong owner or mode.** `logrotate` made it from the
  `create` line; sipnab appends to that file and leaves its mode alone.

## Stop a capture before the disk fills

A capture that runs for days fills its disk one record at a time. When the
disk is full, every output fails at once: `-O`, the vCon files and the audit
trail. `--min-free-disk SIZE` stops the capture while there is still room, with
its files closed, and exits 4.

What sipnab watches: the directory of `-O` (every `--split` file sits beside
it), of `--mcp-audit-file`, `--tui-audit-file` and `--evidence-out`, and of
each vCon rule. For a rule directory that does not exist yet, sipnab watches
the nearest directory above it that does. sipnab reads the free space before
the capture opens and then every 5 seconds, never per packet.

- **Without the flag**, a directory under 1 GiB free gets one warning when it
  crosses under, and the run goes on. The floor is `DEFAULT_WARN_FLOOR`
  (1,073,741,824) bytes. A second warning comes only after the directory has
  recovered to the floor plus a tenth.
- **With `--min-free-disk SIZE`**, a directory under SIZE stops the run. Under
  SIZE before the capture opens, the run does not start.
- **With `--min-free-disk 0`**, sipnab reads nothing and prints no warning.

Prerequisites:

- A sipnab binary with `--min-free-disk` in `sipnab --help`.
- On systemd, a unit with `RestartPreventExitStatus=4`. The packaged unit has
  it, and so does the unit in [Write a unit of your own](#write-a-unit-of-your-own).
  Without it, `Restart=on-failure` starts sipnab again after `RestartSec=`,
  into the same full disk.

Steps:

1. Pick the floor: what the outputs need between the stop and someone freeing
   space, plus what other programs on that file system need. Units are
   binary: `2G` is 2048 MiB.
2. Add the flag to `ExecStart=` with a drop-in
   ([Change the packaged unit with a drop-in](#change-the-packaged-unit-with-a-drop-in)
   shows how):

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/sipnab -N -d any --no-cli-print --syslog -O /var/lib/sipnab/sip.pcapng --pcapng --split filesize:100 --split-keep 48 --min-free-disk 2G
   ```

3. Reload and restart: `sudo systemctl daemon-reload` and then
   `sudo systemctl restart sipnab`.

Verify: give the run a floor no disk can meet, and check that it does not
start. `16777215T` is the largest value the flag takes. This run read a
capture file into a temporary directory, shown here as `DIR`:

```bash
sipnab -N -I capture.pcap -O DIR/out.pcap --min-free-disk 16777215T
```

```text
WARN sipnab::disk_floor: stopping the capture: free disk space under DIR is 1626433282048 bytes (1.5 TiB), below --min-free-disk 18446742974197923840 bytes (16777215.0 TiB)
sipnab stopped: free disk space under DIR is 1626433282048 bytes (1.5 TiB), below --min-free-disk 18446742974197923840 bytes (16777215.0 TiB); exit 4
```

`echo $?` right after it printed `4`. `DIR` holds no `out.pcap`: the capture
never opened. The same command with
`--min-free-disk 1G` read the file, wrote `out.pcap` and exited 0. The
`sipnab stopped:` line goes to stderr even with `SIPNAB_LOG=off`.

After a stop under systemd, `systemctl status sipnab` shows
`status=4/NOPERMISSION` (systemd's name for status 4), and the service stays
stopped.

Troubleshoot:

- **`invalid value '500' for '--min-free-disk <SIZE>'`.** A number needs a
  unit: `500M`. sipnab refuses `MB` and `GB` because the units are binary; write
  `M` or `MiB`.
- **The service starts again after a disk stop.** The unit has no
  `RestartPreventExitStatus=4`; add it in a drop-in.
- **`cannot read the free disk space under DIR`.** sipnab could not open the
  directory before the capture opened. That directory is not checked; the
  others still are.
- **A `--cores` run does not stop mid-read.** sipnab checks a multi-core file
  read only before it starts, not every 5 seconds.
- **The warning appears and nothing stops.** That is the 1 GiB default
  warning. It stops nothing; pass `--min-free-disk SIZE` to stop.

## Acknowledge the recording-law notice in a unit

A run that keeps, writes, decrypts or forwards call audio prints
[the recording-law notice](cli-reference.md#the-recording-law-notice) on
stderr. A unit whose command has `-O`, `--retain-audio`, a decryption flag or
a vCon rule that carries audio is such a run. The packaged unit's own command
is not one.

sipnab prints the notice once for each user and records that under the user's
home directory. A service account often has none, so the journal gets the
notice on every start. Read
[Laws on capturing and recording calls](recording-law.md), determine that the
capture is lawful, and then acknowledge the notice in a drop-in:

```bash
# Run all of these, in order.
sudo mkdir -p /etc/systemd/system/sipnab.service.d
sudo tee /etc/systemd/system/sipnab.service.d/recording-law.conf >/dev/null <<'EOF'
[Service]
Environment=SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1
EOF
sudo systemctl daemon-reload
sudo systemctl restart sipnab
```

`recording_law_acknowledged = true` under `[capture]` in
`/etc/sipnab/sipnab.toml` does the same, for every run that reads that file.

The acknowledgment stops the notice and nothing else. It records no consent,
and it does not make a capture or a recording lawful.

To check it, read the journal after the restart:
`journalctl -u sipnab -b | grep 'Check the law'` prints nothing.

## When the service does not start

`systemctl status sipnab` names the exit status, and the journal names the
reason:

```bash
# Run all of these, in order.
systemctl status sipnab --no-pager | sed -n 3p
journalctl -u sipnab -n 20 --no-pager -o cat
```

sipnab prints the reason it stops on stderr at every log level, so the journal
has it even with `SIPNAB_LOG=off`.

| Exit status | Meaning |
|---|---|
| `1` | A runtime failure, or a value in the config file that sipnab refuses |
| `2` | A flag sipnab refuses, or a pair of flags it refuses together |
| `101` | sipnab panicked. See [Keep crash reports](#keep-crash-reports) |

[Exit codes](cli-reference.md#exit-codes) lists every code.
[Error messages](errors.md) explains each message and what to do about it.

The refusals a service meets most often:

| The journal says | Exit | Fix |
|---|---|---|
| `REST API refuses to start: --api 0.0.0.0:18080 is non-loopback but no --api-key / SIPNAB_API_KEY or --api-signing-key / SIPNAB_API_SIGNING_KEY was supplied.` | 2 | Bind `127.0.0.1`, or give a key as in [Change the packaged unit with a drop-in](#change-the-packaged-unit-with-a-drop-in) |
| `MCP HTTP refuses to start: --mcp-bind 0.0.0.0:18731 is non-loopback but no --mcp-token / --mcp-token-file / SIPNAB_MCP_TOKEN / --mcp-signing-key / --mcp-signing-key-file / SIPNAB_MCP_SIGNING_KEY was supplied. Bind 127.0.0.1, or supply one of them.` | 2 | Bind `127.0.0.1`, or give a token file |
| `metrics server refuses to start: --metrics 0.0.0.0:19090 is non-loopback but no --metrics-auth / --metrics-auth-file was supplied.` | 2 | Bind `127.0.0.1`, or give `--metrics-auth-file` |
| `REST API refuses to start: --api 127.0.0.1:18080 has no certificate` (`MCP HTTP` and `metrics server` say the same) | 2 | A drop-in from before 0.6.0 names no certificate. Add the two flags the message names, with the files in `/etc/sipnab/tls` |
| `HEP listener refuses to start: --hep-listen 0.0.0.0:19060 is non-loopback but neither a shared secret (--hep-auth / --hep-auth-file) nor a source allowlist (--hep-allow) was configured.` | 2 | Add `--hep-allow` with your SIP servers' addresses, or a secret |
| `HEP listener refuses to start: --hep-listen "19060" is not an address. Give it as IP:PORT, for example 127.0.0.1:9060.` | 2 | Give the listener an address and a port, such as `127.0.0.1:19060` |
| `HEP listener refuses to start: --hep-listen localhost:19060 names a host, and sipnab does not resolve a name to decide whether it is loopback.` | 2 | Use a literal address such as `127.0.0.1:19060`, or add `--hep-allow` or a secret |
| `--api-tls-cert (or [api] tls_cert) c.pem was given without --api-tls-key (or [api] tls_key)` | 2 | Give both halves of the pair |
| `k.pem: the API TLS private key: the file can be read by every user (mode 0644); chmod o-r it` | 2 | `chmod o-r` the key: `640` with the `sipnab` group works |
| `failed to bind API to 127.0.0.1:18081: Address already in use (os error 98)` | 2 | Another process holds the port. `ss -ltnp` names it |
| `Permission denied on 'eth0'. This process runs with NoNewPrivs set` | 1 | Grant capture in the unit with `AmbientCapabilities=`, as in [Write a unit of your own](#write-a-unit-of-your-own) |
| `Permission denied on 'eth0'. CAP_NET_RAW is not in this process's capability bounding set` | 1 | Add `CAP_NET_RAW CAP_NET_ADMIN` to the unit's `CapabilityBoundingSet=` |
| `--mcp-token-file '/etc/sipnab/mcp.token': Permission denied (os error 13)` | 2 | Make the file readable by the unit's user |
| `--mcp-token-file '/etc/sipnab/mcp.token': the file can be read by every user (mode 0644); chmod o-r it` | 2 | `chmod 640` the file with the `sipnab` group |
| `invalid config value: /etc/sipnab/sipnab.toml: the config file is world-writable (mode 0666), so any user of this host could make sipnab run a command through alert_exec; chmod o-w it` | 1 | `chmod o-w` the config file |
| `--mcp-audit-file /var/log/sipnab2/mcp-audit.jsonl: Read-only file system (os error 30)` | 2 | Add `LogsDirectory=sipnab` and write under `/var/log/sipnab` |
| `invalid config value: [capture] snaplen must be > 0` | 1 | Correct the key the message names in `sipnab.toml` |

All four listeners' refusals of a routable bind exit 2, and sipnab prints
each before any capture opens. In 0.5.244 and earlier the HEP listener's
exited 1, after the words `Capture source failed to open:`.

**A misspelled key in `sipnab.toml` does not stop the run.** sipnab logs a
warning and ignores the key:

```text
WARN sipnab::config: Unknown config key: capture.snaplenn
```

Run `sipnab -D --config /etc/sipnab/sipnab.toml` after each edit. It prints the
same warning and the configuration sipnab would use, then exits.

## Check that a running service is healthy

| Listener | Route | Credential | Answer |
|---|---|---|---|
| REST API (`--api`) | `GET /health` | none | `200`, body `ok` |
| MCP over HTTP (`--mcp-transport http`) | `GET /health` | the bearer token | `200`, body `ok`; `401` without it |
| Metrics (`--metrics`) | `GET /metrics` | the Basic credential, on a routable bind | `200` and the metrics |

The standalone metrics server has no `/health` route: it answers `404` there.
Use `/metrics` as its check.

A capture that runs but sees nothing is not a failed service. See [A live
capture that sees nothing](troubleshoot-sipnab.md#a-live-capture-that-sees-nothing)
and [A HEP collector that receives
nothing](troubleshoot-sipnab.md#a-hep-collector-that-receives-nothing).

## Related

- [Installing sipnab](install.md): packages, upgrades, and what an upgrade keeps.
- [Bearer-token authentication](auth.md#use-a-token): tokens for the REST API and MCP.
- [Connect an AI agent to sipnab](mcp-deploy.md): an MCP server as a service.
- [Run a live capture without giving sipnab
  root](recipes-capture.md#run-a-live-capture-without-giving-sipnab-root).
- [Config reference](config-reference.md): `[crash]`, `[privilege]` and every
  other key.
