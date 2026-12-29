# Recipes for encrypted traffic

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes when SIP runs over TLS, or audio over SRTP, and sipnab shows
nothing or shows no content. Which one fits depends on what you can get: a key
log file, the server's private key, or administrator rights on the SIP host.

Key files and decrypted captures are secrets. Keep them where only you can read
them, and delete them afterwards.

## Decrypt SIP over TLS when you can restart the phone or server — key log file (SSLKEYLOGFILE)

**Problem:** TLS-encrypted SIP captures are unreadable without keys.

### Live decryption (UA produces keys, sipnab follows)

Build sipnab with the `tls` feature, or use `--features full`:

```bash
cargo build --release --features tls,hep,api
```

On the SIP user agent, set `SSLKEYLOGFILE` in its environment. The user agent is a different machine from the capture host.
It must be a program that supports the variable: [The endpoint writes a key log](tls-capture.md#the-endpoint-writes-a-key-log) says which do.

```bash
SSLKEYLOGFILE=/tmp/sipua.keylog /opt/myua/bin/start
```

Then, on the capture host, start sipnab watching that keylog file for live updates:

```bash
sudo sipnab -N -d eth0 \
            --keylog /tmp/sipua.keylog --keylog-watch
```

### Decrypt a capture you already recorded

Capture the encrypted pcap normally:

```bash
sudo sipnab -N -d eth0 -O encrypted.pcap
```

Later, decrypt it using the keylog the UA wrote during the call. Later can be minutes or months:

```bash
sipnab -I encrypted.pcap --keylog /tmp/sipua.keylog
```

### Export encrypted packets for Wireshark

The default `raw` mode writes original packets without embedding TLS keys:

```bash
sipnab -I encrypted.pcap --keylog /tmp/sipua.keylog \
       -O original.pcap --pcap-export-mode raw
```

To let Wireshark decrypt the original bytes, explicitly embed a Decryption
Secrets Block in PCAP-NG. This file contains TLS keys:

```bash
sipnab -I encrypted.pcap --keylog /tmp/sipua.keylog \
       --pcapng -O wireshark-friendly.pcapng --pcap-export-mode encrypted+dsb
```

To write what sipnab decrypted as plaintext, with no keys in the file, use `decrypted`.

- SIP over TLS and WSS comes out as plain SIP.
- SRTP comes out as plain RTP:

```bash
sipnab -I encrypted.pcap --keylog /tmp/sipua.keylog \
       --pcapng -O plaintext.pcapng --pcap-export-mode decrypted
```

This file holds readable signaling. When sipnab has SRTP keys, it also holds listenable audio.
So treat it like the call itself.

- Its PCAP-NG section comment says sipnab decrypted it.
- Each rebuilt frame names its source (TLS, WSS or SRTP).
- The run ends with one line of counts.
  - The counts include what it copied as captured, because it could not decrypt it.

### Decrypt SRTP from a DTLS keylog

```bash
sipnab -I capture.pcap --dtls-keylog /tmp/dtls.keylog
```

### Decrypt traffic from a daemon you cannot restart

Everything above needs the SIP daemon to cooperate.

- `SSLKEYLOGFILE` has to be in its environment when it starts.
- On a running production Kamailio, OpenSIPS or Asterisk, that means a restart.
- A restart is usually the reason you are looking at the capture in the first place.

[eCapture](https://github.com/gojue/ecapture) reads the TLS master secrets straight out of the process.
It uses eBPF uprobes on the TLS library.

- It needs nothing from the daemon: no environment variable, no configuration, no restart.
- It writes the same NSS keylog format sipnab already consumes.

On the SIP host, as root:

```bash
ecapture tls -m keylog --keylogfile=/tmp/sip.keylog
```

Then point sipnab at that file, exactly as in [Live decryption (UA produces keys, sipnab follows)](#live-decryption-ua-produces-keys-sipnab-follows):

```bash
sudo sipnab -N -d eth0 --keylog /tmp/sip.keylog --keylog-watch
```

`-m keylog` is the mode for a LIVE capture.
It hands sipnab keys while sipnab reads the wire itself.
eCapture's `-m text` emits plaintext. That is a different artifact: bytes that never existed on the wire in that form.

**`-m pcap` is neither.**

- It writes the real encrypted frames.
- It embeds the secrets in the file as a pcapng Decryption Secrets Block.
- So it produces exactly the artifact this section argues for -- with no live sipnab at all.
- That is [One file, taken off the host, that decrypts itself](#one-file-taken-off-the-host-that-decrypts-itself).
  - It is the easier recipe of the two when you can work from a file.

**Pitfalls:**

- `tls` is a **build-time** feature, not a runtime flag.
  - There is no `sipnab --features tls` invocation. Pass `--features` to `cargo build` and use the resulting binary.
  - To check what a binary carries, run `sipnab --version`.
    - It prints the version, the commit, and the compiled feature list.
    - `tls` in that list means the build decrypts.
  - `sipnab --help | grep -E '\-\-keylog|\-\-tls-key'` answers the same question from the flag surface.
    - If the flags appear, the build has `tls`.
- The keylog format is the standard NSS `SSLKEYLOGFILE` (one line per session).
  - It is the same format Firefox/Chrome/curl produce.
- TLS 1.3 + ECDH ephemeral handshakes are fully supported via the `aws-lc-rs` backend.
- eCapture is a separate program under Apache-2.0.
  - sipnab neither bundles nor links it.
  - It needs `CAP_BPF`/`CAP_PERFMON` or root.
  - It needs Linux 4.18+ on x86_64, or 5.5+ on aarch64.
  - It does not need kernel BTF. Without it, eCapture loads its non-CO-RE bytecode instead.
- A keylog is key material.
  - It decrypts every session it covers. So treat the file as a secret.
  - sipnab disables core dumps once decryption is active, for the same reason.
- Keys only appear for handshakes eCapture was running for.
  - Start it before the calls you care about.
  - It cannot recover a session whose handshake it missed.

### Decrypt without writing the keys to disk

[Decrypt traffic from a daemon you cannot restart](#decrypt-traffic-from-a-daemon-you-cannot-restart) leaves master secrets in a file.

- That file decrypts every session it covers.
- That is why the pitfall above says to treat it as a secret.
- sipnab can take the same keylog lines over a pipe instead. Then they never reach a disk at all.

Hand sipnab the read end of a pipe with `--keylog-fd`:

```bash
sudo sh -c 'ecapture tls -m keylog --keylogfile=/dev/stdout | sipnab -N -d eth0 --keylog-fd 0'
```

Or use a named pipe, when a supervisor starts the two halves separately:

Create the pipe once:

```bash
sudo mkfifo -m 600 /run/sip.keys
```

then read it as a live stream:

```bash
sudo sipnab -N -d eth0 --keylog /run/sip.keys --keylog-watch
```

`--keylog` accepts a FIFO and reads it as a live stream.

- `--keylog-fd` implies `--keylog-watch`.
  - A descriptor from a running producer has nothing to read at startup, and everything to read later.
- Pass one or the other, never both.

**Start the extractor yourself. sipnab cannot start it for you.**

- It sets `PR_SET_NO_NEW_PRIVS` at startup, and every child inherits it.
- So a process sipnab spawns can never acquire the `CAP_BPF` eCapture needs.
- Start the extractor from a supervisor, and hand sipnab the read end.

**Pitfalls:**

- sipnab opens whatever `--keylog` names, a FIFO or a file, **before** it drops privileges.
  - It opens capture devices there for the same reason.
  - A path under `/run` is unreachable once sipnab has dropped to an unprivileged user or entered a `--chroot`.
- An inherited descriptor needs no privilege at all.
  - So `--keylog-fd` works whatever sipnab drops to afterwards.
- A program sipnab starts, such as an `--alert-exec` hook, does not hold the pipe.
  - With `--keylog-fd 0` its standard input has already ended.
- Core dumps are still disabled, exactly as for a keylog file.
  - The secrets arrive over a pipe, but land in the same process memory.

### Read TLS with no keys at all

[Decrypt traffic from a daemon you cannot restart](#decrypt-traffic-from-a-daemon-you-cannot-restart) and [Decrypt without writing the keys to disk](#decrypt-without-writing-the-keys-to-disk) still need session secrets from somewhere. This recipe needs none.

- sipnab puts a kernel uprobe on the TLS library's write function.
- It reads the plaintext **before encryption**.
- No certificate, no private key, no keylog, and nothing restarted.

**Look before you probe.** This installs nothing. It answers whether the capture is worth starting:

```bash
sudo sipnab --uprobe-list
```

```text
FLAVOR        INODE  PIDS  LIBRARY
OpenSSL     14166752     1  /proc/982690/root/usr/lib/aarch64-linux-gnu/libssl.so.3
wolfSSL     17433084     1  /proc/982702/root/usr/lib/aarch64-linux-gnu/libwolfssl.so.42.2.0
OpenSSL        21143    12  /usr/lib/aarch64-linux-gnu/libssl.so.3
```

Then capture. sipnab probes every library listed, not one.

- A host commonly runs both OpenSSL and wolfSSL.
- Probing only the one you had in mind misses the rest without saying so:

```bash
sudo sipnab -N --uprobe-tls
```

Narrow it if only one stack is yours to read:

```bash
sudo sipnab -N --uprobe-tls --uprobe-flavor openssl
```

Or name a library yourself. That is the only way to attach to a daemon that has **not started yet**.
Discovery can only see what is already mapped:

```bash
sudo sipnab -N --uprobe-tls --uprobe-library /usr/lib/x86_64-linux-gnu/libssl.so.3
```

**What this gives up.**

- A uprobe sees the bytes an application handed its TLS library.
- It sees nothing about the socket beneath.
- So dialogs from this source carry **no addresses and port 0**.
- sipnab labels them `uprobe:<comm>/<pid>` instead. That names the process, not a peer.
- It never invents an address it did not observe.

**Pitfalls:**

- Needs root and a mounted `tracefs`. Without root, where `tracefs` is root's
  alone (mode `0700`, as on the test host), it needs `CAP_PERFMON` +
  `CAP_DAC_OVERRIDE`, and `CAP_SYS_PTRACE` to find other users' libraries.
  `CAP_SYS_ADMIN` + `CAP_PERFMON` alone are not enough: sipnab 0.5.299 refused
  such a run on 2026-12-18, on Linux 6.8.
  - Unprivileged, `/proc/<pid>/maps` is readable only for your own processes.
  - So `--uprobe-list` quietly shows a fraction of the host.
  - Run it as root before concluding a daemon is not using TLS.
- **Containers.** The path a containerized process sees names a *different file* from sipnab's namespace.
  - sipnab handles this by matching inodes and probing through `/proc/<pid>/root`.
  - That is why the listing above shows such paths.
  - If you pass `--uprobe-library` by hand for a container, pass the `/proc/<pid>/root/<path>` form, such as `/proc/4242/root/usr/lib/x86_64-linux-gnu/libssl.so.3`.
  - Otherwise the probe attaches to the host's copy and captures nothing.
- GnuTLS is not probed.
  - Its write function has a different signature.
  - Attaching the OpenSSL probe shape to it would read the wrong register.
- This input can never transmit.
  - `--hep-allow-kill` has an equivalent for HEP input.
  - There is no such flag here, because sipnab has no observed peer to answer to.
- A probe reads at most 2048 bytes of a write.
  - sipnab leaves a larger SIP message out rather than present a fragment as a whole message.
  - On exit it says how many it left out.

### Read TLS *and* who the peer was

[Read TLS with no keys at all](#read-tls-with-no-keys-at-all) gives you the plaintext but no addresses.

- A uprobe sees the bytes an application handed its TLS library.
- It sees nothing about the socket beneath.
- So those dialogs name a process rather than a peer.

The `bpf` backend closes that gap.

- It pairs each write with the `tcp_sendmsg` that carried it: same thread, back to back.
- It reports the addresses the plaintext actually went out on:

```bash
sudo sipnab -N --uprobe-tls --uprobe-backend bpf
```

```text
200 OK     127.0.0.1:15061 -> 127.0.0.1:36160  TCP  uprobe:python3/349147#0
REGISTER   127.0.0.1:36160 -> 127.0.0.1:15061  TCP  uprobe:python3/349147#1
200 OK     127.0.0.1:15061 -> 127.0.0.1:36172  TCP  uprobe:python3/349147#2
```

Each request and its response share an ephemeral port. A second connection gets a different one.
The pairing binds each write to **its own** socket.

**What it needs, and what it refuses:**

- a sipnab built with `--features bpf`.
  - That needs a nightly toolchain and `cargo install bpf-linker`.
  - Without them, sipnab still builds and every other backend still works.
  - This one refuses at runtime and names the missing tool.
- a kernel with `CONFIG_DEBUG_INFO_BTF`.
  - BTF is the **BPF Type Format**. It is the kernel's description of its own structs and where each member sits.
  - Check with `ls /sys/kernel/btf/vmlinux`.
  - sipnab reads the socket layout out of that BTF at load time.
  - So the program keeps working across kernels, instead of matching only the one that compiled it.
- root, as [Read TLS with no keys at all](#read-tls-with-no-keys-at-all) does.

You may ask for it on a build or a kernel that cannot run it. Then sipnab **refuses** rather than falling back to `tracefs`.

- The addresses are the only reason to choose this backend.
- A silent downgrade would hand you a capture with none.

**Pitfalls:**

- **`--portrange` does not apply.**
  - The port a uprobe reports is whatever the socket actually used. That is often ephemeral.
  - sipnab keeps the message whatever the port. Releases through 0.5.299 dropped it unless `--portrange` covered the port.
- A write the TLS library buffered rather than sent arrives with **no addresses**.
  - That is exactly like a capture from [Read TLS with no keys at all](#read-tls-with-no-keys-at-all).
  - sipnab does not guess a peer for it. A guessed one would be indistinguishable from an observed one.
- The kernel and the daemon may disagree about which symbol carries the plaintext.
  - OpenSSL 3 applications increasingly call `SSL_write_ex`.
  - Check with `nm -D --undefined-only /path/to/app | grep SSL_write`.
  - Pass `--uprobe-symbol` if it differs.

**Runnable example:** [Read TLS without keys: the half that needs no kernel](client-examples.md#read-tls-without-keys-the-half-that-needs-no-kernel) needs no root and no BTF.
It shows what sipnab makes of the records the BPF program of this backend publishes.

---

### One file, taken off the host, that decrypts itself

[Decrypt traffic from a daemon you cannot restart](#decrypt-traffic-from-a-daemon-you-cannot-restart) and [Decrypt without writing the keys to disk](#decrypt-without-writing-the-keys-to-disk) keep sipnab running beside the daemon.
This recipe does not run sipnab on the SIP host at all.

- eCapture writes one file there.
- You copy it somewhere else.
- sipnab reads it with no keylog, no flags and no configuration -- because the secrets are inside the file.

On the SIP host, as root:

```bash
ecapture tls -m pcap -i eth0 -w /tmp/sip-tls.pcapng tcp port 5061
```

Stop it with Ctrl-C when you have the calls you need. Copy the file off, and read it anywhere:

```bash
sipnab -N -I sip-tls.pcapng --portrange 1-65535 --report
```

That is the whole recipe. There is no `--keylog`.

- `-m pcap` puts the master secrets in the file as a **pcapng Decryption Secrets Block**.
- sipnab reads a DSB automatically.
- Wireshark reads the same file for the same reason.

The first line of the output names the embedded secrets. The call table follows:

```text
TLS decryption active: 6 secret(s) from embedded DSB in sip-tls.pcapng
Call-ID                       From   To     State       Code  Msgs
tls-split-invite-1@127.0.0.1  uac    echo   Completed   200   7
```

**Which recipe to reach for:**

| You want | Use |
|---|---|
| A live view, decrypted as calls happen | [A key log file](#decrypt-traffic-from-a-daemon-you-cannot-restart) or [no keys on the disk](#decrypt-without-writing-the-keys-to-disk). sipnab runs beside the daemon |
| One file to take away, open later, or hand to somebody | [One file that decrypts itself](#one-file-taken-off-the-host-that-decrypts-itself). Nothing runs on the host afterwards |
| The real wire bytes, verifiable independently | Either. Both keep the encrypted frames; neither writes plaintext |

**Pitfalls:**

- **`-m pcap` needs more from the kernel than `-m keylog` does.**
  - It attaches a TC (traffic control) classifier to the interface as well as the uprobes.
  - So the kernel needs `CONFIG_NET_CLS_BPF`.
  - On a kernel without it, eCapture starts and loads its bytecode. Then it fails with
    `couldn't add a ingress filter to interface 1: netlink receive: no such file
    or directory`.
  - Check the kernel configuration before you plan around this recipe. `# CONFIG_NET_CLS_BPF is not set` means `-m pcap` cannot run there:

    ```bash
    zcat /proc/config.gz | grep NET_CLS_BPF
    ```

  - `-m keylog` ([Decrypt traffic from a daemon you cannot restart](#decrypt-traffic-from-a-daemon-you-cannot-restart)) needs only the uprobes. It runs on such a kernel.
- **`-i` takes a real interface, and it is not optional.**
  - `-m pcap` captures through the interface, not through the process.
  - So use `-i lo` for loopback traffic, and the SIP-facing NIC otherwise.
- **Widen the port range when the SIP is not on 5060-5061.**
  - The default `--portrange` is 5060-5061. A decrypted file whose SIP runs on another port reports no calls.
  - sipnab logs `SIP outside --portrange 5060-5061 is being skipped` and names the busiest port it saw.
  - The command above passes `--portrange 1-65535` for that reason.
- **eCapture needs no BTF.**
  - On a kernel with none, it falls back to its own non-CO-RE bytecode.
  - It logs the file it loaded (`bytecode/openssl_3_0_0_kern_noncore.o`).
  - A missing `/sys/kernel/btf/vmlinux` is not a reason to skip this.
- **The file is key material.**
  - A DSB decrypts every session in it.
  - So the pcapng is as sensitive as the keylog in [Decrypt traffic from a daemon you cannot restart](#decrypt-traffic-from-a-daemon-you-cannot-restart), and more portable.
  - Treat it that way when you copy it off the host.
- Same as [Decrypt traffic from a daemon you cannot restart](#decrypt-traffic-from-a-daemon-you-cannot-restart):
  - eCapture is a separate Apache-2.0 program that sipnab neither bundles nor links.
  - It captures only handshakes it was running for.

## Decrypt TLS with the server's private key

**Problem:** You hold the SIP server's TLS private key, and no keylog.
Nobody was running one when the calls happened.

`-k`/`--tls-key` takes the PEM private key. It uses it to recover the pre-master secret:

```bash
sudo sipnab -N -d eth0 -k /etc/sipnab/server-key.pem
```

The same key reads a capture you already recorded: `sipnab -N -I capture.pcap -k /etc/sipnab/server-key.pem --report`.
sipnab refuses to start when it cannot read the key. It does not capture everything and decrypt nothing.

**What to look for:**

- This works for **TLS 1.2 RSA key exchange only**, with an AES-GCM suite.
  - Those are the handshakes with no forward secrecy.
  - The client encrypts the pre-master secret to the server's key. So that key recovers it afterwards.
- If the decryption produces nothing, look at the cipher suite in the handshake before suspecting the key.
  - An ECDHE or DHE suite is doing exactly the job it exists to do.
  - Up to 0.5.303, sipnab also decrypts nothing when both ends agreed on the extended master secret, the default of OpenSSL 3. From 0.5.304 it does.

**Pitfalls:**

- **Forward secrecy is the normal case now, and it defeats this.**
  - ECDHE and DHE handshakes need one of these:
    - `--keylog` ([Decrypt SIP over TLS when you can restart the phone or server — key log file (SSLKEYLOGFILE)](#decrypt-sip-over-tls-when-you-can-restart-the-phone-or-server--key-log-file-sslkeylogfile)),
    - a uprobe ([Read TLS with no keys at all](#read-tls-with-no-keys-at-all)).
  - A server key cannot recover them, and no flag changes that.
- TLS 1.3 removed RSA key exchange entirely.
  - On a TLS 1.3 capture, this flag has nothing to do.
- A server private key is a larger secret than a keylog.
  - A keylog decrypts the sessions it covers.
  - This decrypts every session that key ever protected.
  - sipnab disables core dumps once decryption is active, for the same reason it does with a keylog.

## Next

- [TLS capture](tls-capture.md)
- [Recipes for calls that went wrong](recipes-calls.md)
