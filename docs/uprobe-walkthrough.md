# Reading SIP over TLS without keys — step by step

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

A step-by-step walkthrough of sipnab's uprobe and eBPF capture. It covers:

- what it is;
- what it is **not**;
- whether your machine can run it at all;
- how to use it.

---

## Read this first

sipnab can show you SIP that only ever exists encrypted on the wire. It needs:

- no private key;
- no `SSLKEYLOGFILE`;
- no restart of the daemon.

**This is not an attack on TLS.**

- Nothing here decrypts a captured packet.
- None of it works against traffic on the wire or against another machine.
- What it does is far simpler. It reads the plaintext:
  - **inside a process you already control**;
  - at the moment that process hands the bytes to its TLS library;
  - before any encryption happens.

| Question | Answer |
|---|---|
| **What it needs** | `root` on the machine running the SIP daemon |
| **What it reads** | memory of processes on that machine |
| **What it cannot do** | decrypt a pcap, read another host, or recover a session key |

If you have root on a box, you can already read any process's memory with a
debugger.

- This is the same authority, aimed at one function and filtered to SIP.
- It gives you nothing you did not already have. It just makes it practical.

## Security implications, stated plainly

It is easy to under-read the sentence above. Here is what it means in
operational terms.

- **Anyone who can run this can read every SIP session on that host.**
  - This holds for every process that uses a probed TLS library, not only the
    daemon you had in mind.
  - That includes `Authorization` headers, `Proxy-Authorization`, any
    credential a UA sends, and the contents of `MESSAGE` bodies.
- **The captured plaintext is as sensitive as the session itself.**
  - Treat a capture from this feature the way you would treat a keylog.
  - It is not a redacted summary. It is the traffic.
- **It leaves kernel state.**
  - A probe attaches to a library FILE, not to your process.
  - So it costs every process mapping that library for as long as it stays
    there.
  - sipnab removes them on exit. See [Cleaning up](#cleaning-up) for how to
    confirm, and what to do if a crash left some behind.
- **It cannot transmit.**
  - sipnab refuses to send anything derived from this input.
  - Scanner-kill and every other response path stays shut for uprobe captures.
  - No flag opens it, because sipnab never observed a peer to answer to.
- **Least privilege.**
  - Attaching needs root, or a user holding `CAP_PERFMON` and
    `CAP_DAC_OVERRIDE` where `tracefs` is root's alone (mode `0700`, as on the
    test host). Finding libraries in other users' processes also needs
    `CAP_SYS_PTRACE`.
  - `CAP_SYS_ADMIN` + `CAP_PERFMON` alone are not enough there. On
    2026-12-18, on Linux 6.8, sipnab 0.5.299 refused such a run, and a run with
    `CAP_PERFMON` + `CAP_DAC_OVERRIDE` captured and removed its probes.
  - A root run drops to `--user` once it has attached the probes.
  - Run the capture for as long as you need it rather than leaving it
    attached.

If your threat model does not allow reading process memory on that host, this
feature is not for you. Use [`--keylog`](recipes-tls.md#decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile)
with a key the endpoint produces deliberately.

## Can your system run this at all?

**It does not work everywhere, and it fails closed rather than quietly.**
There are three requirements, in the order they bite.

### Linux with tracefs — required for either backend

```bash
uname -s; ls -d /sys/kernel/tracing
```

Expect `Linux` and the directory to exist.

- macOS, Windows and any BSD have no uprobes at all.
- On those, sipnab refuses with a message saying so. It does not start a
  capture that could never see anything.
- If the directory is missing, mount it:

```bash
sudo mount -t tracefs nodev /sys/kernel/tracing
```

### Root, at the moment sipnab attaches a probe

```bash
id -u
```

Expect `0`.

- sipnab drops privileges *after* it attaches.
- So a server started with `--user` cannot attach probes later.
- That is why the MCP tool refuses on a dropped server rather than failing
  halfway.

### BTF — required only for the eBPF backend

```bash
ls -l /sys/kernel/btf/vmlinux
```

BTF is the **BPF Type Format**: the kernel's description of its own structs.

- sipnab reads the socket layout from it at load time.
- So the program keeps working across kernels, instead of matching only the one
  that compiled it.

**If this file does not exist, the eBPF backend cannot run on this machine.**

- That is a property of the kernel build (`CONFIG_DEBUG_INFO_BTF=y`).
- It is not something sipnab can work around.
- No amount of privilege changes it.
- The `tracefs` backend still works. You simply do not get peer addresses.

A container **cannot** have BTF its host lacks, because it shares the kernel.
Checking inside a container tells you about the host.

### The quickest answer to all three

```bash
sudo sipnab --uprobe-list
```

It installs nothing. It prints what a capture would probe:

```text
FLAVOR        INODE  PIDS  LIBRARY
OpenSSL        21143    12  /proc/954/root/usr/lib/x86_64-linux-gnu/libssl.so.3
wolfSSL     17433084     1  /proc/982702/root/usr/lib/libwolfssl.so.42.2.0
```

There is no silent empty answer. When nothing matches, `--uprobe-list` says
so and names both readings:

```text
No TLS library is mapped by any process sipnab can see. Either nothing here uses OpenSSL or wolfSSL, or sipnab cannot read /proc/<pid>/maps — try again as root.
```

An unprivileged run sees only its own processes. So run it as root before
concluding the host uses no TLS.

Some libraries sipnab can see but cannot reach from its own mount namespace.
That is almost always one inside a container.

- Such a library lists as `(UNREACHABLE)`, with a count of how many.
- It does not quietly drop out.

## Before you start

- **A Linux host that passes the checks in
  [Can your system run this at all?](#can-your-system-run-this-at-all)**
  tracefs for either backend, and BTF for the eBPF backend.
- **Root on that host when sipnab attaches,** through `sudo` or a root shell.
- **sipnab on the host that runs the TLS process.** A uprobe reads the memory
  of a process on the same kernel, so sipnab runs where the SIP server or
  client runs, not on a mirror port.
- **A process that sends or receives SIP over TLS with OpenSSL or wolfSSL,**
  running, with traffic to read.
- **Nothing on any other system.** The SIP server keeps its configuration,
  its certificate and its key, and the far end of each TLS connection is
  not changed.

## Walkthrough: the tracefs backend

This is the default.

- It works on any Linux with tracefs.
- It needs no BTF and no special build.

### See what is there

```bash
sudo sipnab --uprobe-list
```

### Capture

```bash
sudo sipnab -N --uprobe-tls
```

A message from a uprobe has port 0, and `--portrange` does not apply to
uprobe input, so the default range keeps it. Releases through 0.5.299 applied
the range, counted every uprobe message as SIP outside `--portrange` and
analyzed nothing unless the command added `--portrange 0-65535`.

sipnab probes every TLS library it finds, because a host commonly runs more
than one. Narrow it if only one stack is yours to read:

```bash
sudo sipnab -N --uprobe-tls --uprobe-flavor openssl
```

### Read the output, and know what is missing

The message lines of a run on 2026-12-18 of a sipnab build carrying the fixes
listed after 0.5.299 in the changelog, as root under the default
`--portrange`. A Python client sent a `REGISTER` over TLS to a local server,
which answered `200 OK`. Both wrote through the probed library. Python writes
with `SSL_write_ex`, so the run added `--uprobe-symbol SSL_write_ex`:

```text
17:17:12.199 0.0.0.0:0 -> 0.0.0.0:0 200 OK TCP origin=uprobe
17:17:12.199 0.0.0.0:0 -> 0.0.0.0:0 REGISTER TCP origin=uprobe
```

Each write prints once. sipnab 0.5.299 printed each one four times, once per
probe size, when `--portrange` let them through.

Dialogs carry **no addresses and port 0**, labeled `uprobe:<comm>/<pid>`.

- A uprobe sees the bytes an application handed its TLS library.
- It sees nothing about the socket beneath.
- So sipnab names the process rather than inventing a peer.

`origin=uprobe` closes the last gap that leaves.

- Without it, `0.0.0.0:0 ->
  0.0.0.0:0` reads exactly like a wire capture whose addressing sipnab failed to
  parse. The reader cannot tell the two apart.
- Every surface carries the same mark:
  - the `--json` line adds `"input_origin": "uprobe"`;
  - the TUI's raw viewer appends it to the info line.
- A wire capture stays unmarked.

The frame pointer beside it is honest about the same thing.

- `--show-frame` on a `uprobe:` pointer **refuses** and names the process the
  bytes came out of.
- The reason: there is no capture to seek into and nothing to verify the bytes
  against.

```bash
sipnab --show-frame 'uprobe:opensips/954#3'
```

If you need the peer, that is the eBPF backend below.

### The symbol may not be the one you expect

A probe on the wrong symbol captures **nothing while looking perfectly
healthy**. The capture runs, attaches, and reports zero messages.

OpenSSL 3 applications increasingly call `SSL_write_ex` rather than
`SSL_write`:

```bash
nm -D --undefined-only /usr/sbin/opensips | grep -i ssl_write
```

Then pass what you found:

```bash
sudo sipnab -N --uprobe-tls --uprobe-symbol SSL_write_ex
```

## Walkthrough: the eBPF backend

This backend adds the one thing tracefs cannot: **who the peer was**.

### What it needs beyond the above

- a sipnab whose build produced the kernel programs. That build takes all of
  these on the build host:
  - `--features bpf`;
  - **and** a nightly toolchain;
  - **and** `cargo install bpf-linker`.
- `CONFIG_DEBUG_INFO_BTF=y` at run time.

Without either, sipnab **refuses** rather than falling back to `tracefs`.

- The addresses are the only reason to choose this backend.
- So a silent downgrade would leave you with the worst outcome: a capture with
  no peers and no reason given.

### `--features bpf` alone is not enough, and the build says so quietly

Read this before trusting a binary you built yourself.

The feature compiles the loader.

- The kernel programs come from a second, nightly build. The main build runs it
  for you.
- That inner build needs `bpf-linker` and a nightly toolchain.

**When either is missing the outer build still succeeds.** It then:

- prints a `cargo:warning`;
- embeds an empty placeholder object;
- carries on.

So the binary advertises `bpf` in `--version` and has no programs to load.

sipnab catches that at attach time. It refuses by name rather than attaching to
nothing:

```text
this binary carries the `bpf` feature but no kernel programs: it was built on a
machine without bpf-linker. Rebuild where `cargo install bpf-linker` has run, or
use --uprobe-backend tracefs, which needs neither it nor BTF
```

Degrading is the right trade for a contributor's laptop.
`--all-features` sweeps this feature into every clippy and rustdoc run.

It is the wrong trade for an artifact other people install. Set
`SIPNAB_BPF_REQUIRED=1` in the build environment. The same missing
prerequisite then becomes a hard build failure instead:

```bash
SIPNAB_BPF_REQUIRED=1 cargo build --release --features bpf
```

The release workflow sets it on exactly the targets that ship the feature: the
Linux glibc builds.

- So a published binary advertising `bpf` carries the programs.
- The static musl and macOS artifacts do not carry the feature at all.

### Run it

```bash
sudo sipnab -N --uprobe-tls --uprobe-backend bpf
```

The lines below are from the run recorded when this section was first
written up, on 2026-08-16, around sipnab 0.5.103. A current release prints each message in
the format the tracefs section shows, with these addresses in place of
`0.0.0.0:0`. The `bpf` backend has not been re-run since: it needs a kernel
with BTF.

```text
200 OK     127.0.0.1:15061 -> 127.0.0.1:36160  TCP  uprobe:python3/349147#0
REGISTER   127.0.0.1:36160 -> 127.0.0.1:15061  TCP  uprobe:python3/349147#1
```

`--portrange` does not apply here either.

- The port a uprobe reports is whatever the socket actually used, often
  ephemeral.
- sipnab keeps the message whatever the port. Releases through 0.5.299
  dropped it unless `--portrange` covered the port.

### How sipnab recovers the peer, and when it cannot

- A uprobe on the write symbol sees plaintext and no socket.
- A kernel probe on `tcp_sendmsg` sees the socket and only ciphertext.
- sipnab pairs them **by thread**. A TLS library encrypts and sends on the
  calling thread, back to back.

Sometimes that pairing does not hold, for example a write the library buffered
rather than sent.

- Then sipnab reports the message with **no addresses at all**, exactly as a
  tracefs capture does.
- sipnab does not guess a peer. A guessed one would be indistinguishable from
  an observed one.

## Check that it worked

Before a capture, the listing shows what sipnab would probe. It installs
nothing:

```bash
sudo sipnab --uprobe-list
```

A host with a TLS library mapped prints a table that starts with this line,
then one row for each library:

```text
FLAVOR        INODE  PIDS  LIBRARY
```

During a capture, each SIP message the probed process sends or receives
prints as one line that ends `origin=uprobe`, as
[Read the output, and know what is missing](#read-the-output-and-know-what-is-missing)
shows. A capture that attaches and prints no such line while the process
handles calls has not worked: see the row for 0 messages under
[Troubleshooting](#troubleshooting).

What ran: on 2026-11-11, sipnab 0.5.245 ran `sipnab --uprobe-list` without
root on Ubuntu 24.04 (Linux 6.8, aarch64) and printed the header and three
OpenSSL rows. Not run for this section: a capture as root, which attaches
probes to every process on the host that maps the library.

## Cleaning up

Probes are kernel state that outlives the process which created them.

- sipnab removes its own on exit, also after a root run dropped privileges:
  it removes them through the `uprobe_events` file it opened as root. On
  2026-12-18 a build carrying that fix dropped to `nobody`, and on exit
  `uprobe_events` held none of its probes.
- sipnab 0.5.299 and earlier could not: after the drop, the exit logged
  `failed to remove uprobe(s)`, the name of each probe, and
  `Permission denied (os error 13)`. With those releases, run with
  `--no-priv-drop`, or remove the probes by hand as below.
- sipnab still logs `failed to remove uprobe(s)` when the kernel refuses a
  removal, for example while another tracer reads the same probe.
- Confirm with:

```bash
sudo grep sipnab_ /sys/kernel/tracing/uprobe_events
```

That should print nothing. If a crash left some behind, remove each by name:

```bash
sudo sh -c 'echo "-:sipnab_1234_l0_b64" >> /sys/kernel/tracing/uprobe_events'
```

**Never truncate that file.**

- Every other tracer on the host shares it.
- Emptying it takes their probes with it.

The eBPF backend needs none of this. The kernel frees its programs and maps
when sipnab exits.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| `Permission denied attaching TLS probes (--uprobe-tls).`, exit 1, from `sipnab -N --uprobe-tls` | sipnab was not root when it attached | Run it with `sudo`, as the message says. `sipnab --setup-caps` grants the rights for a capture on an interface; attaching a probe needs root, as [Root, at the moment sipnab attaches a probe](#root-at-the-moment-sipnab-attaches-a-probe) says. Releases through 0.5.246 printed `Permission denied on 'capture source'.` and named `sipnab --setup-caps` here |
| `--uprobe-list` finds no TLS library | Unprivileged, so `/proc/<pid>/maps` opens only for your own processes | Re-run as root before concluding the host uses no TLS |
| `no kernel programs` from a binary you built | `--features bpf` compiled the loader, and the inner nightly build found no `bpf-linker` | Rebuild on a host carrying `bpf-linker`, with `SIPNAB_BPF_REQUIRED=1` so the gap fails the build |
| Capture attaches, reports 0 messages | Almost always the wrong symbol | `nm -D --undefined-only <binary> \| grep -i ssl_write`, then `--uprobe-symbol` |
| `the BPF backend needs this kernel's BTF to locate the socket addresses, and could not read it: <error>. The tracefs backend works without BTF but cannot report addresses`, where `<error>` is the reason the read failed | No `CONFIG_DEBUG_INFO_BTF` | Use `--uprobe-backend tracefs`; no privilege fixes this |
| `no kernel programs: it was built on a machine without bpf-linker` | The binary carries the feature but not the programs | Rebuild where `cargo install bpf-linker` has run, or use `tracefs` |
| Addresses are `0.0.0.0:0` on the eBPF backend | The write and its send did not pair on one thread | Expected, and honest — sipnab never guesses a peer |
| Messages missing under load | The kernel dropped records the reader could not keep up with | sipnab reports the count on exit, so the loss is visible rather than hidden |
| `a TLS library in use cannot be probed and will NOT be captured: <library>: <reason>` | From 0.6.3. sipnab found a file with a TLS library's name in use and cannot read it as one, or it is larger than 64 MiB. sipnab captures from the other libraries. Earlier releases stopped | Look at who runs the process that uses the file. If you need this library, name it with `--uprobe-library`: sipnab then puts no limit on its size |
| `N TLS libraries are in use, and sipnab probes at most 64` | From 0.6.3. sipnab probes the files that root owns first, then the ones that the most processes use | Name the ones you need with `--uprobe-library` |
| `none of the N TLS libraries found could be probed` | From 0.6.3. Each library has its own warning before this line | Read the warnings; the reason is in each |
| `uprobe capture: N SIP write(s) were larger than 2048 bytes` on exit | A probe reads at most 2048 bytes of a write, so sipnab saw only the start of those messages | sipnab leaves them out rather than show a partial message as a whole one. Read them from a capture decrypted with a key log (`--keylog`) |
| Each message prints four times, or prints only under `--portrange 0-65535` | sipnab 0.5.299 or earlier | Upgrade. Later releases print each write once and do not apply `--portrange` to uprobe input |
| A container's traffic is missing | The path in `maps` names a different file in sipnab's namespace | Handled automatically by inode; if naming a library by hand, use the `/proc/<pid>/root/<path>` form, such as `/proc/4242/root/usr/lib/x86_64-linux-gnu/libssl.so.3` |

## What this cannot do

- Decrypt a pcap. There is no key here: sipnab reads the plaintext before the
  library encrypts it.
- Read another host. The probe is on a library file on the local machine.
- Recover a session key. sipnab never sees one.
- Work without root, or without Linux.
- Answer a scanner. This input can never transmit, by design.
- Promise every message with `--uprobe-backend bpf`.
  - That backend holds at most 4096 writes until each one's send. A write whose
    thread ends before a send keeps its place until sipnab stops.
  - Once every place is full, sipnab loses the messages of new threads and does
    not count them. A restart frees the places.
  - The default backend has no such limit. Use it on a host where many threads
    end during a TLS write.

## See also

- The short recipes:
  [Read TLS with no keys at all](recipes-tls.md#read-tls-with-no-keys-at-all) and
  [Read TLS *and* who the peer was](recipes-tls.md#read-tls-and-who-the-peer-was)
- [CLI reference](cli-reference.md#tls--decryption) — every uprobe flag in one table
- [Internals](internals/uprobe-capture.md) — how it works and why each part
  refuses rather than guesses
