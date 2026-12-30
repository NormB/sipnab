# Turn on the file sandbox and the system-call filter

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

sipnab has two confinement controls, both off by default:

- `--sandbox` uses Linux's Landlock to limit which files the process can open
  once startup is over.
- `--seccomp enforce` kills the process on any system call outside an
  allowlist you derive on the machine that runs it.

This page turns both on for the two common deployments, the packaged systemd
unit and the container image. It says what each blocks, how to see a denial,
and how to turn them off again.
[Capture with the least privilege](least-privilege.md) explains each control
in depth, and [seccomp and Landlock](design/syscall-sandbox.md) records how
the project designed and measured them.

## Tested on

On 2026-12-13, in an Ubuntu 24.04 virtual machine (aarch64, kernel
6.8.0, Landlock ABI 4): the packaged unit with both drop-ins, a build of
`main` with the fixes, and the 0.5.286 image with `--sandbox required` and
`--seccomp log` under Docker 29.1.3. The log lines on this page are from
those runs. Not run: the filter inside the container, which needs 0.5.291
or later.

## Before you start

- **Linux, with Landlock.** Landlock needs kernel 5.13 or newer with
  `landlock` in its LSM list:

  ```sh
  cat /sys/kernel/security/lsm
  ```

  Ubuntu 24.04's kernel has it. Check yours: a Debian 13 virtualization-host
  kernel checked for this page in December 2026 did not list it. Without it, `--sandbox
  best-effort` captures unconfined and says so, and `--sandbox required`
  refuses to start.
- **For the filter, 0.5.291 or later.** 0.5.290 and earlier refuse
  `--seccomp enforce` with every list and beside `--sandbox`, and their
  derivation script writes no list when the set does not settle and leaves
  out writing a capture.
- **Root on the capture machine**, to derive the allowlist.
- **No other system changes.** Both controls act on the sipnab process alone.

## What each control blocks

| Control | Blocks after startup | Does not block |
|---|---|---|
| `--sandbox` | Opening, creating or removing any file outside the paths the run names: its inputs, the directory of every output its flags and config keys name, the directories of the files it reads again on renewal, and the crash-report directory. Running another program | Sockets of any kind, files already open, the capture thread's own opens before the sandbox installs |
| `--seccomp enforce` | Every system call not in the list: the kernel kills the process with `SIGSYS` | Anything a listed call can do |

The run may write into these directories, and into no other:

| Setting | Directory |
|---|---|
| `-O`, `--save-calls`, `--vcon-out`, `--redact-map`, `--evidence-out`, `--mcp-audit-file`, `--tui-audit-file`, `--export-audio-out` | The one the file is in |
| `--export-vcon-dir`, `--export-mermaid-dir`, each `[[vcon.rule]]` `dir`, `--mcp-file-root` | The one named |
| `--fleet-spool-dir`, for a fleet member | The one named |
| `--journal-dir`, with an action enabled | The one named |
| `[crash] report_dir` | The one named, when it exists at the start |
| `--notes` and the config file, in the terminal UI | The one the file is in |
| Archives opened from the terminal UI, or through a server's file tools | One directory made for the run in the temporary directory |

sipnab creates the vCon, diagram, spool and journal directories before the sandbox
installs, since it can grant only a directory that exists.

In 0.5.303 and earlier the sandbox left out all of these but `-O`,
`--mcp-file-root` and the crash reports. The first two results come from
0.5.302 on Linux 6.12 with Landlock ABI 5, on 2026-12-23:

- A fleet member wrote no heartbeat under it, and said so once: `fleet member: not
  reporting: --fleet-spool-dir '<dir>': Permission denied (os error 13)`.
- A run with `--allow-action` did not start, because it could not open its
  journal.
- sipnab could not create an `-O` file named without a directory.

What still fails under the sandbox:

- **Any program sipnab starts**: `--alert-exec`, `--on-dialog-exec`,
  `--on-quality-exec`, a `[[vcon.enrich]]` `command`, and `tfps_ctl` for
  `--allow-action`. The program would inherit the sandbox and reach neither its
  libraries nor its own files. sipnab names the settings at its start: `the path sandbox lets
  this run start no other program, so these cannot run:`. The actions journal
  still records what a caller asked for.
- **Saving from the terminal UI** into a directory not in the table.
- **`sipnab g729 install` from the terminal UI.** Install the tables first.

Leave `--sandbox` off on a run that needs one of them.

## Turn them on in the packaged systemd unit

### The file sandbox

The packaged unit makes the certificate in `/etc/sipnab/tls` when it first
starts. Without that unit, make it once with
`sudo sipnab cert create --dir /etc/sipnab/tls`:
[Make a certificate](auth.md#make-a-certificate).

Add a drop-in that repeats the packaged command with `--sandbox required`:

```sh
# Run all of these, in order.
sudo mkdir -p /etc/systemd/system/sipnab.service.d
sudo tee /etc/systemd/system/sipnab.service.d/confine.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
  --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem --sandbox required
EOF
sudo systemctl daemon-reload
sudo systemctl restart sipnab
```

The empty `ExecStart=` clears the packaged command before the new one.

### The system-call filter

Derive the list on this machine, against the installed binary, while SIP
traffic flows on the interface. The script and the capture it replays are in
the source tree of the release you installed, 0.5.291 or later. The commands
fetch them for that version, since a list must come from the script of the
binary it is for. `eth0` is your capture interface:

```sh
# Run all of these, in order.
VERSION=$(sipnab --version | awk '{print $2; exit}')
curl -fsSLO "https://raw.githubusercontent.com/NormB/sipnab/v$VERSION/scripts/derive-seccomp-allowlist.sh"
curl -fsSLO "https://raw.githubusercontent.com/NormB/sipnab/v$VERSION/tests/pcap-samples/sip-rtp-g711.pcap"
sudo install -d /etc/sipnab
sudo SIPNAB_DERIVE_FIXTURE=sip-rtp-g711.pcap SIPNAB_DERIVE_OUT=/etc/sipnab/seccomp.allow \
  sh derive-seccomp-allowlist.sh /usr/bin/sipnab eth0
```

It runs sipnab in eighteen shapes under `--seccomp log` and prints
`SETTLED` once the last shapes add no call. Only then does it write
`/etc/sipnab/seccomp.allow`: the numbers, one per line, under a
`# sipnab-features:` line naming the binary's features. On `NOT CONVERGED`
it writes nothing. Run it again with more traffic.

Then name the list and add `--seccomp enforce` to the drop-in:

```sh
# Run all of these, in order.
sudo tee /etc/systemd/system/sipnab.service.d/confine.conf <<'EOF'
[Service]
Environment=SIPNAB_SECCOMP_ALLOWLIST=/etc/sipnab/seccomp.allow
ExecStart=
ExecStart=/usr/bin/sipnab -N -d any --no-cli-print --syslog --metrics 127.0.0.1:9090 \
  --metrics-tls-cert /etc/sipnab/tls/cert.pem --metrics-tls-key /etc/sipnab/tls/key.pem \
  --sandbox required --seccomp enforce
EOF
sudo systemctl daemon-reload
sudo systemctl restart sipnab
```

Derive again after every upgrade, and after you add a flag: a new feature
makes calls the old list lacks. `enforce` refuses a list whose features line
lacks one of the binary's features.

## Turn them on in the container

The image runs as the user `sipnab`. The default seccomp profile of Docker
lets sipnab install both controls. A live capture names no file, and sipnab
refuses a sandbox that grants nothing, so give the run a writable output directory
owned by uid 999, the uid of `sipnab` in the 0.5.286 and 0.5.299 images:

```sh
# Run all of these, in order.
TAG=0.5.286
sudo install -d -o 999 /srv/sipnab
docker run -d --name sipnab --net=host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v /srv/sipnab:/out \
  "ghcr.io/normb/sipnab:$TAG" -N -d eth0 -O /out/sip.pcap --sandbox required
```

From 0.5.302, a captured packet is in `/out/sip.pcap` within about a tenth of
a second. In earlier images, such as the 0.5.286 above, the file can stay at 0
bytes on light traffic, because sipnab wrote a classic pcap file 512 KiB at a
time and the rest when the run ended. With those, read the file after
`docker stop sipnab`.

For the filter, set `TAG` to 0.5.291 or later and fetch the script of that
version, as on the host. Derive the list with the image's own binary, since its
libraries differ from the host's: run the script on the host with a wrapper
as `<sipnab>` that runs `docker run --rm --net=host --cap-add NET_RAW --cap-add NET_ADMIN -v "$PWD:$PWD" -w "$PWD" ghcr.io/normb/sipnab:$TAG "$@"`,
and run the script with `TMPDIR="$PWD"`: its shapes write under its work
directory, which must be inside the one directory the wrapper mounts.
The kernel log the script reads is the host's. That wrapper was not run for
this page. Then mount the list and name it:

```sh
docker run -d --name sipnab --net=host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v /srv/sipnab:/out -v /etc/sipnab/seccomp.allow:/etc/sipnab/seccomp.allow:ro \
  -e SIPNAB_SECCOMP_ALLOWLIST=/etc/sipnab/seccomp.allow \
  "ghcr.io/normb/sipnab:$TAG" -N -d eth0 -O /out/sip.pcap --sandbox required --seccomp enforce
```

## Check that they are on

Each control logs one line at startup:

```sh
sudo journalctl -u sipnab -b | grep -E 'path sandbox|Syscall filter'
```

```text
INFO sipnab::app::bootstrap: path sandbox ENFORCED (Landlock ABI 4, 2 path rule(s)). Reads and writes outside those paths now fail with EACCES. Sockets are not bounded: this ruleset governs the filesystem only.
WARN sipnab::app::bootstrap: Syscall filter ENFORCING: 46 system calls are permitted and any other ends this process immediately, with the number in the kernel log. The list came from SIPNAB_SECCOMP_ALLOWLIST, which is the only place it can come from — a list that settled on one machine killed the process on another of the same architecture, so a list that ships in a binary is a list derived somewhere you have never been. If yours was not produced by scripts/derive-seccomp-allowlist.sh on THIS host, against THIS build, running the features this capture uses, turn this off.
```

For the container, read `docker logs sipnab` instead.

## See a denial

- **The sandbox** denies an open, and the feature that asked names the path
  and `Permission denied (os error 13)` in sipnab's log. The run goes on.
- **The filter** kills the process. systemd logs
  `Main process exited, code=dumped, status=31/SYS`, and the kernel log names
  the call:

  ```sh
  sudo journalctl -k | grep 'type=1326' | grep -v code=0x7ffc0000
  ```

  ```text
  audit: type=1326 audit(1797126048.322:11321): auid=4294967295 uid=999 gid=988 ses=4294967295 subj=unconfined pid=54498 comm="metrics-conn" exe="/usr/bin/sipnab" sig=31 arch=c00000b7 syscall=206 compat=0 ip=0xeb6aba24e7c8 code=0x80000000
  ```

  That record came from a list derived before the derivation exercised
  `--metrics` with a client: the first scrape of `/metrics` called `sendto`
  (206 on arm64), which the list lacked. Derive again, with traffic and with
  every flag the unit uses.

## Back out the change

```sh
# Run all of these, in order.
sudo rm /etc/systemd/system/sipnab.service.d/confine.conf
sudo systemctl daemon-reload
sudo systemctl restart sipnab
```

For the container, start it again without `--sandbox`, `--seccomp` and the
variable. Neither control leaves anything behind.

## When something does not work

| Symptom | Cause | Fix |
|---|---|---|
| `--sandbox required` refuses: `no readable path to grant` | The run names no file, as a live capture without an output | Add `-O` into a writable directory, or use `best-effort` |
| `--sandbox required` refuses: `has no Landlock` | The kernel lacks it or leaves it out of `lsm=` | `best-effort`, or a kernel with `landlock` in `/sys/kernel/security/lsm` |
| `--seccomp enforce` refuses: `does not record the features` | The list has no `# sipnab-features:` line | Derive again with `SIPNAB_DERIVE_OUT` |
| `--seccomp enforce` refuses: `also carries <feature>` | The binary has a feature the list was not derived with, as after an upgrade | Derive again against this binary |
| The unit dies with `status=31/SYS` | The list lacks a call this run makes | Read the `syscall=` number from the kernel log, derive again exercising that feature |
| A vCon export, `--evidence-out` or a fleet member fails with `Permission denied` | 0.5.303 or earlier, whose sandbox does not name that directory | Update sipnab, or leave `--sandbox` off for that run |
