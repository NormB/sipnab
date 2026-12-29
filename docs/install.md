# Installing sipnab

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

sipnab is a single binary.

- The static Linux musl build needs nothing else.
- The other builds load the system's libpcap. macOS always has it, and a Linux
  package manager installs it.
- You do not need Rust, a compiler, or a toolchain to run it. Those are only
  for the build-it-yourself path near the end of this page.

Most people need only [the one-line installer](#install-in-one-command). Then
[Getting started](get-started.md) goes on to a first result with a sample capture.

## I want to

| Your goal | Go to |
|---|---|
| Install it and get working | [Install in one command](#install-in-one-command) |
| Confirm the install actually worked | [Check it worked](#check-it-worked) |
| Avoid piping a script from the internet into a shell | [Download a release binary yourself](#download-a-release-binary-yourself) |
| Use `apt`, `dnf`, or Homebrew | [Install with your package manager](#install-with-your-package-manager) |
| Compile it myself | [Build it from source](#build-it-from-source) |
| Capture live traffic without running as root | [Capture live traffic without root](#capture-live-traffic-without-root) |
| Prove a download is genuine before trusting it | [Verify a download is genuine](#verify-a-download-is-genuine) |
| Run it in a container | [Run it in Docker](#run-it-in-docker) |
| Drive it from an AI agent | [Turn on the MCP server](#turn-on-the-mcp-server) |
| Move to a newer release | [Upgrade sipnab](#upgrade-sipnab) |
| Take it off this machine | [Uninstall it](#uninstall-it) |
| Fix an install that failed | [When something does not work](#when-something-does-not-work) |
| Tell the project about a vulnerability | [Report a security problem](#report-a-security-problem) |

## Before you start

- **A supported host.** Linux on x86_64 or aarch64, or macOS on Apple Silicon
  (aarch64). From 0.5.294 there is no release archive for an Intel Mac:
  see [Intel Macs](#intel-macs).
- **`curl`, `tar` and a checksum tool** (`sha256sum` or `shasum`) for the
  one-line installer. It stops with an error when one is missing.
- **libpcap, for the `-gnu` build only.** The installer does not install it.
  On a glibc Linux host that has `libpcap.so.0.8` it installs the `-gnu`
  build. On a host without that library it installs the static musl build,
  which needs nothing. macOS has libpcap.
- **Root only to write the install directory.** The installer uses `sudo` when
  `/usr/local/bin` is not writable. Set `SIPNAB_INSTALL_DIR` to a directory you
  own and it needs no root. Reading capture files needs no privileges. Live
  capture needs root or the capabilities that
  [Capture live traffic without root](#capture-live-traffic-without-root)
  grants.
- **No change on any other system.** The host must reach four names over
  HTTPS (TCP port 443) during the install:
  - `sipnab.com` for the script,
  - `api.github.com` for the latest version number,
  - `github.com` for the release files,
  - `release-assets.githubusercontent.com`, where `github.com` redirects each
    release file.

  On a network that filters outbound traffic, allow those or
  [download a release binary yourself](#download-a-release-binary-yourself) on
  another host and copy it over.

## Install in one command

One command on Linux (x86_64/aarch64) or macOS on Apple Silicon:

```bash
curl -fsSL https://sipnab.com/install.sh | sh
```

The macOS archive of a release follows the Linux files, once the macOS tests
have passed on that release. Until then the script installs the newest release
that has one on a Mac.

The install script:

- detects your OS, CPU architecture, glibc version, and whether the host has
  `libpcap.so.0.8`,
- downloads the matching versioned release tarball
  (`sipnab-<version>-<target-triple>.tar.gz`) together with its `.sha256` file,
- **verifies the checksum**,
- installs the binary to `/usr/local/bin` (using `sudo` only if that directory
  isn't writable), and the audio plugin beside it when the tarball holds one.

Prefer to read it first: <https://sipnab.com/install.sh>.

Two environment variables tune it. To pin a specific version instead of taking
whatever the latest release is:

```bash
curl -fsSL https://sipnab.com/install.sh | SIPNAB_VERSION=0.6.3 sh
```

To install somewhere other than `/usr/local/bin`, use a directory you already
own. Then root never enters into it:

```bash
curl -fsSL https://sipnab.com/install.sh | SIPNAB_INSTALL_DIR="$HOME/.local/bin" sh
```

Then confirm it landed. It is one command, and the answer is the version plus
the features compiled in:

```bash
sipnab --version
```

If that prints a version, the install worked.

When the installer stops, its last line names the reason:

| The installer prints | Cause | Fix |
|---|---|---|
| `sipnab-install: error: could not determine the latest version (set SIPNAB_VERSION to pin one)` | It could not reach `api.github.com`, or GitHub refused the request, for example for its rate limit | Pin the release: `SIPNAB_VERSION=0.6.3` |
| `sipnab-install: error: download failed: https://github.com/NormB/sipnab/releases/download/v9.9.9/sipnab-9.9.9-aarch64-unknown-linux-gnu.tar.gz` | No release has that version, or `github.com` is unreachable | Check the version on the [releases page](https://github.com/NormB/sipnab/releases) |
| `sipnab-install: error: sha256 mismatch for <file> — download corrupted or tampered, aborting` | The tarball does not match its `.sha256` file | Run it again. If it repeats, download by hand and [verify the download](#verify-a-download-is-genuine) |
| `sipnab-install: error: neither sha256sum nor shasum found; refusing to install unverified binary` | The host has no checksum tool | Install `coreutils` (Linux) |
| `sipnab-install: error: sipnab 0.5.294 has no prebuilt archive for Intel Macs; 0.5.293 is the last release with one.` | An Intel Mac, and a release after 0.5.293 | See [Intel Macs](#intel-macs) |
| `sipnab-install: /tmp/bin is not writable — using sudo`, then `sudo: not found` and `sipnab-install: error: install to /tmp/bin failed` | `SIPNAB_INSTALL_DIR` names a directory you cannot write, and there is no `sudo` | Create the directory as your user first, or run as root |

Each of these exits with status 1 and installs nothing.

**The installer does not install libpcap.** The `-gnu` build loads
`libpcap.so.0.8`, Debian's name for libpcap, at startup. The installer looks
for that library in the `ldconfig` cache, or in the library directories when
there is no cache. When the library is missing it installs the static musl
build instead and says so:

```text
sipnab-install: libpcap.so.0.8 not found — using the static musl build (no TUI audio, WASM plugins, vCon export, eBPF uprobe backend or fleet history store). For the gnu build, install libpcap0.8t64 (Debian 13, Ubuntu 24.04) or libpcap0.8 (Debian 12) and run the installer again; on Fedora or RHEL install the .rpm package instead
```

- To get the `-gnu` build with TUI audio on Debian or Ubuntu, install the
  package the line names and run the installer again.
- Fedora and RHEL name the library `libpcap.so.1`, so no package there
  provides `libpcap.so.0.8`. The `.rpm` package links `libpcap.so.1`; see
  [Install with your package manager](#install-with-your-package-manager).
- Check what the installer finds: `/sbin/ldconfig -p | grep libpcap.so.0.8`.
  No output means it installs the musl build.

Before 2026-11-10 the installer chose the `-gnu` build on the glibc version
alone. On a host without the library, the first run then failed:

```text
sipnab: error while loading shared libraries: libpcap.so.0.8: cannot open shared object file: No such file or directory
```

Run the installer again to replace that binary.

- Go to [Check it worked](#check-it-worked) for the fuller checks, or
  [Next steps](#next-steps) to start reading captures.
- If the shell cannot find `sipnab`, the install directory is not on your
  `PATH`. See [Check it worked](#check-it-worked).

On Linux the installer chooses between two builds.
- Hosts with glibc 2.36 or newer (Debian 12+, Ubuntu 23.04+) and
  `libpcap.so.0.8` installed get the dynamically linked **`-gnu`** build.
- Older hosts, hosts with no glibc, and hosts without `libpcap.so.0.8`
  get the static **musl** build. It needs nothing else.
  - It lacks TUI audio playback, WASM plugins, vCon export, Ogg Opus
    recordings, the eBPF uprobe backend and the fleet history store.
  - It reads password-protected ZIP and 7z archives like every other release
    build ([Read captures from tar, ZIP and 7z archives](archives.md)).

## Download a release binary yourself

Every [GitHub release](https://github.com/NormB/sipnab/releases) ships the
artifacts below. This table is the reference. The
[download page](https://sipnab.com/download) carries the same files as
ready-made links for the current release.

### Release artifacts

Substitute the release version for `<version>` throughout.

- `SHA256SUMS.txt` covers every package, tarball, symbol file and SBOM.
- The tarballs additionally ship an individual `.sha256` sidecar.

| File | CPU | Runs on | Notes |
|---|---|---|---|
| `sipnab_<version>_amd64.deb` | x86_64 / amd64 | Debian 12+, Ubuntu 23.04+ | apt-managed, full features |
| `sipnab_<version>_arm64.deb` | aarch64 / arm64 | Debian 12+, Ubuntu 23.04+ | apt-managed, full features |
| `sipnab_<version>_amd64-noaudio.deb` | x86_64 / amd64 | Debian 12+, Ubuntu 23.04+ | no ALSA dependency, for headless servers; no live audio playback, WASM plugins, Ogg Opus recordings or [fleet history store](fleet-history.md#keep-call-history-at-the-center); carries vCon export from 0.5.253, with WAV recordings |
| `sipnab_<version>_arm64-noaudio.deb` | aarch64 / arm64 | Debian 12+, Ubuntu 23.04+ | no ALSA dependency, for headless servers; no live audio playback, WASM plugins, Ogg Opus recordings or [fleet history store](fleet-history.md#keep-call-history-at-the-center); carries vCon export from 0.5.253, with WAV recordings |
| `sipnab-<version>-1.x86_64.rpm` | x86_64 / amd64 | RHEL/Fedora, glibc >= 2.36 | dnf/rpm-managed, full features |
| `sipnab-<version>-1.aarch64.rpm` | aarch64 / arm64 | RHEL/Fedora, glibc >= 2.36 | dnf/rpm-managed, full features |
| `sipnab-<version>-1.x86_64-noaudio.rpm` | x86_64 / amd64 | RHEL/Fedora, glibc >= 2.36 | no ALSA weak dependency; no live audio playback, WASM plugins, Ogg Opus recordings or [fleet history store](fleet-history.md#keep-call-history-at-the-center); carries vCon export from 0.5.253, with WAV recordings |
| `sipnab-<version>-1.aarch64-noaudio.rpm` | aarch64 / arm64 | RHEL/Fedora, glibc >= 2.36 | no ALSA weak dependency; no live audio playback, WASM plugins, Ogg Opus recordings or [fleet history store](fleet-history.md#keep-call-history-at-the-center); carries vCon export from 0.5.253, with WAV recordings |
| `sipnab-<version>-x86_64-unknown-linux-musl.tar.gz` | x86_64 / amd64 | any Linux, any glibc, Alpine | static — no live audio playback, WASM plugins, vCon export, Ogg Opus recordings, eBPF uprobe backend or [fleet history store](fleet-history.md#keep-call-history-at-the-center) |
| `sipnab-<version>-aarch64-unknown-linux-musl.tar.gz` | aarch64 / arm64 | any Linux, any glibc, Alpine | static — no live audio playback, WASM plugins, vCon export, Ogg Opus recordings, eBPF uprobe backend or [fleet history store](fleet-history.md#keep-call-history-at-the-center) |
| `sipnab-<version>-x86_64-unknown-linux-gnu.tar.gz` | x86_64 / amd64 | glibc >= 2.36 + libpcap | full features; no audio plugin in 0.5.118 to 0.5.232 ([why](#the-audio-plugin-in-linux-packages)) |
| `sipnab-<version>-aarch64-unknown-linux-gnu.tar.gz` | aarch64 / arm64 | glibc >= 2.36 + libpcap | full features; no audio plugin in 0.5.118 to 0.5.232 ([why](#the-audio-plugin-in-linux-packages)) |
| `sipnab-<version>-aarch64-apple-darwin.tar.gz` | Apple Silicon | macOS 11.0+ | M-series Macs. No archive for Intel Macs from 0.5.294: see [Intel Macs](#intel-macs) |
| `sipnab-<version>-<target>.debug` | per target | — | Linux symbol file for the binary of the same name, for reading a [crash report](troubleshoot-sipnab.md#send-us-a-crash-report) or a core dump. One per tarball, plus `-noaudio` ones for the `-noaudio` packages |
| `sipnab-<version>-<target>.dSYM.zip` | per target | — | macOS symbol bundle, the same for the macOS tarball |
| `SHA256SUMS.txt` | — | — | checksums for every package, tarball, symbol file, and SBOM |
| `sipnab-<version>.cdx.json` | — | — | CycloneDX SBOM — full dependency tree |
| `sipnab-audio-<version>.cdx.json` | — | — | CycloneDX SBOM — audio feature subtree |
| `v<version>.tar.gz`, `v<version>.zip` | — | anywhere Rust 1.99+ builds | tagged source tree |

### Intel Macs

0.5.293 is the last release with an archive for Intel Macs,
`sipnab-0.5.293-x86_64-apple-darwin.tar.gz`. From 0.5.294 a release holds one
macOS archive, for Apple Silicon, and no `x86_64-apple-darwin` archive,
`.sha256` file or `.dSYM.zip`.

The project stopped building it because GitHub's macOS runners are scarce. An
account runs five macOS jobs at a time, and each release waited in that queue
for two builds. The Intel build was also the one release binary that the
release could not run before it shipped: the macOS runners are arm64.

On an Intel Mac, from 0.5.294:

- **Build the release with cargo.** Install Rust from <https://rustup.rs> and
  the Xcode Command Line Tools, which hold the libpcap headers
  ([macOS](#macos)), then run:

  ```bash
  cargo install sipnab --features full --locked
  ```

  [Install with cargo](#install-with-cargo) and
  [Build it from source](#build-it-from-source) describe the result.
- **Or stay on 0.5.293.** Its archive stays on its
  [release page](https://github.com/NormB/sipnab/releases/tag/v0.5.293), and
  the installer still fetches it when you pin that version:

  ```bash
  curl -fsSL https://sipnab.com/install.sh | SIPNAB_VERSION="0.5.293" sh
  ```

  That release gets no fixes.

The installer and Homebrew both stop on an Intel Mac instead of fetching a
file that does not exist:

- The installer prints `sipnab-install: error: sipnab <version> has no
  prebuilt archive for Intel Macs`, with both ways on.
- `brew install NormB/tap/sipnab` prints `The arm64 architecture is required
  for this software.` Nobody ran that command on an Intel Mac for this page:
  the text is the one Homebrew gives a formula that declares
  `depends_on arch: :arm64`, as the formula does from 0.5.294.

### Which capture backends an artifact can reach

libpcap selects a capture backend from the device name. sipnab passes the
name through.

- `--device netmap:eth0` reaches libpcap's netmap module when the libpcap
  behind that binary carries one.
- **Which artifact you installed decides whether it was**. The three families
  differ:

| Artifact family | libpcap | netmap | DPDK | AF_XDP |
|---|---|---|---|---|
| `*-linux-musl.tar.gz` | statically linked, 1.10.6 | compiled in: netmap API 14 from 0.5.184, API 13 on 0.5.183 and earlier (see below) | no | no |
| `*-linux-gnu.tar.gz`, `.deb`, `.rpm`, Docker image, Homebrew on Linux | the host's, at runtime | whatever your distribution built | almost never | no |
| `*-apple-darwin.tar.gz`, Homebrew on macOS | the one macOS ships, `/usr/lib/libpcap.A.dylib`, at runtime | no | no | no |

> **Warning:** capture on a `netmap:` device only on an interface dedicated to
> capture, such as a SPAN or mirror port, never on one the host needs.
> libpcap's netmap module takes the interface's rings away from the kernel, so
> the host stops receiving that interface's traffic for as long as the capture
> runs. A `netmap:` capture on the interface that carries your SIP service
> stops that service from receiving traffic until sipnab exits.

Debian and Ubuntu build libpcap without netmap.

- So the `.deb`, the `.rpm` and the Docker image answer
  `No such device exists` for a `netmap:` name.
- The static musl tarballs answer `netmap open: cannot access netmap:eth0`
  instead. This is a different error, and the difference is the whole point:
  - the first says the module is absent,
  - the second says the module tried and your kernel has no netmap device.

macOS builds libpcap on BPF alone, with netmap and DPDK both left out.
Homebrew on macOS installs the same darwin tarball rather than bringing a
libpcap of its own. A `netmap:` or `dpdk:` name on a Mac reaches nothing.

No artifact sipnab publishes carries DPDK. No libpcap has an AF_XDP backend at
all. So an `xdp:` name is never a capture path.

Ask sipnab what its own binary runs. The second line of `--version` is the
libpcap it loaded. sipnab asks the library at runtime rather than recording it
at build time. So on a gnu build it names your host's library:

```bash
sipnab --version
```

On a musl tarball that line reads:

```text
libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3 and netmap); alternate capture backends named: netmap
```

and on Debian 13's libpcap:

```text
libpcap version 1.10.5 (with TPACKET_V3); alternate capture backends named: none
```

A backend the banner does not name remains unconfirmed rather than absent.

- libpcap puts netmap in its banner only from 1.10.6.
- libpcap names DPDK only in a build that captures from DPDK alone.
- The same report is the `libpcap` block of the MCP
  [`server_capabilities`](mcp-tools-server.md#server_capabilities) tool and of
  the REST [`GET /v1/capabilities`](api-routes-server.md#get-v1capabilities) route.
- It also sits under the version in the TUI help view (F1).

A sipnab that predates the report prints only the first line. For one of
those, look for the banner yourself:

```bash
strings "$(command -v sipnab)" | grep 'libpcap version'
```

An empty result means the binary links your system's libpcap rather than
embedding one. Ask that library instead:

```bash
strings /usr/lib/*/libpcap.so.* | grep 'libpcap version'
```

#### Fix a netmap capture that fails on an older release

Later releases fix three `netmap:` failures. Check your release with
`sipnab --version`, find the symptom below, and
[upgrade](#upgrade-sipnab) to the release in the last column or later.

| Symptom | Affected releases | Fixed in |
|---|---|---|
| On a musl tarball, a `netmap:` open fails with `nm_open [948] NIOCREGIF failed: Invalid argument netmap:<iface>`, and the kernel log says `Minimum supported API is 14 (requested 13)` | 0.5.183 and earlier, musl tarballs | 0.5.184 |
| The capture stops, often while idle, and the kernel log records a segfault at address 0 in the `capture-netmap` thread | 0.5.188 and earlier | 0.5.189 |
| A `netmap:` capture on a link with no traffic does not stop on SIGTERM or at the end of `--duration` | 0.5.189 and earlier | 0.5.190 |

### The audio plugin in Linux packages

Live audio playback in the TUI loads a separate plugin,
`libsipnab_audio.so` on Linux and `libsipnab_audio.dylib` on macOS. From
0.5.118 to 0.5.232 the Linux gnu tarballs and the standard `.deb` and `.rpm`
held no plugin, and the packages recommended no sound library. 0.5.233 ships
the plugin again:

| Artifact (0.6.3) | Plugin | `Recommends` |
|---|---|---|
| `sipnab_<version>_<arch>.deb` | `/usr/lib/sipnab/libsipnab_audio.so` | `libasound2` or `libasound2t64` |
| `sipnab-<version>-1.<arch>.rpm` | `/usr/lib/sipnab/libsipnab_audio.so` | `alsa-lib` |
| `sipnab-<version>-<arch>-unknown-linux-gnu.tar.gz` | `libsipnab_audio.so` | — |
| `sipnab-<version>-<arch>-apple-darwin.tar.gz` | `libsipnab_audio.dylib` | — |

The `-noaudio` packages hold no plugin and recommend nothing. Before 0.5.233,
0.5.117 is the last release whose gnu tarballs and standard packages held the
plugin. In 0.5.118 to 0.5.232, `sipnab --version` still lists `audio`, because
the release builds the binary with the feature. Every other part of `audio`,
WAV export included, is in the binary and works without the plugin.

Check what a package holds before you install it:

```bash
dpkg-deb -c "sipnab_${VERSION}_amd64.deb" | grep libsipnab_audio
```

No output means no plugin.

### Architecture naming

`x86_64` = `amd64` (Intel/AMD) and `aarch64` = `arm64` (ARM) are the same chips
under two spellings.

- Tarballs and `.rpm` packages use `x86_64`/`aarch64`.
- `.deb` packages use `amd64`/`arm64`.
- `uname -m` reports which one you have.

The `unknown` in `x86_64-unknown-linux-gnu` is the **vendor** field of the Rust
target triple (`arch-vendor-os-abi`).

- It is the canonical value meaning "no specific vendor". That is why the
  macOS files say `apple` in that position.
- It is part of the platform name, not a failed detection or a broken build.
- `SHA256SUMS.txt`, the build-provenance attestation and the install script
  all use the same names.

Every command below reads the release number from a `VERSION` variable. Set
it first, in the same shell, to the release you want, e.g. 0.6.3 for the
latest:

```bash
VERSION=0.6.3
```

On Linux x86_64, the static musl tarball runs on any distro and any glibc,
Alpine included:

- Download the tarball:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab-$VERSION-x86_64-unknown-linux-musl.tar.gz"
   ```

- Unpack it:

   ```bash
   tar xzf "sipnab-$VERSION-x86_64-unknown-linux-musl.tar.gz"
   ```

- Install the binary:

   ```bash
   sudo install -m 755 "sipnab-$VERSION-x86_64-unknown-linux-musl/sipnab" /usr/local/bin/sipnab
   ```

The same three steps on Linux aarch64, against the aarch64 musl tarball:

- Download the tarball:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab-$VERSION-aarch64-unknown-linux-musl.tar.gz"
   ```

- Unpack it:

   ```bash
   tar xzf "sipnab-$VERSION-aarch64-unknown-linux-musl.tar.gz"
   ```

- Install the binary:

   ```bash
   sudo install -m 755 "sipnab-$VERSION-aarch64-unknown-linux-musl/sipnab" /usr/local/bin/sipnab
   ```

A manual download of the gnu build that checks the checksum before installing.
`TARGET` names the build. The tarball unpacks into `./sipnab-$VERSION-$TARGET/`:

- Set the target:

   ```bash
   TARGET=x86_64-unknown-linux-gnu
   ```

- Download the tarball:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab-$VERSION-$TARGET.tar.gz"
   ```

- Download its checksum file:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab-$VERSION-$TARGET.tar.gz.sha256"
   ```

- Check the checksum:

   ```bash
   sha256sum -c "sipnab-$VERSION-$TARGET.tar.gz.sha256"
   ```

- Unpack the tarball:

   ```bash
   tar -xzf "sipnab-$VERSION-$TARGET.tar.gz"
   ```

- Install the binary:

   ```bash
   sudo install -m 755 "sipnab-$VERSION-$TARGET/sipnab" /usr/local/bin/sipnab
   ```

- Install the audio plugin in the same directory as the binary:

   ```bash
   sudo install -m 644 "sipnab-$VERSION-$TARGET/libsipnab_audio.so" /usr/local/bin/libsipnab_audio.so
   ```

The dynamic builds, whose names end in `-unknown-linux-gnu.tar.gz`, are the
ones that can add TUI audio playback. From 0.5.233 the tarball holds the
playback plugin (`libsipnab_audio.so`) beside the binary. From 0.5.118 to
0.5.232 it held the binary, the man page and the license files only, and the
last step fails with `cannot stat`. Skip it for those releases. sipnab looks
for the plugin next to its own executable, then in `/usr/lib/sipnab/`, then
through the dynamic loader's search path. Without the last step playback is
off. See
[The audio plugin in Linux packages](#the-audio-plugin-in-linux-packages).

To check that sipnab finds the plugin, open a call's RTP stream in the TUI and
start playback. When the plugin is missing, the status line starts with
`Audio init failed: Audio playback unavailable — the sipnab audio plugin or
libasound2 is not installed`. The plugin also needs `libasound2`
(`libasound2t64` on Debian 13 and Ubuntu 24.04).

- They require glibc >= 2.36 (Debian 12+, Ubuntu 23.04+) and libpcap.
- On an older distribution they can fail with
  `` version `GLIBC_2.NN' not found ``, where `NN` is the first version the
  host lacks. Use the static musl build there.

## Install with cargo

```bash
cargo install sipnab --features full
```

> **On Alpine or any musl target, `--features full` does not give you audio.**
>
> - The playback plugin arrives through `dlopen`.
> - Static musl has no dynamic loader. It returns "Dynamic loading not
>   supported".
> - The build succeeds and the binary reports `audio` in `--version`. But
>   playback can never work.
> - Build without the `audio` feature. Or build dynamically linked
>   (`RUSTFLAGS="-C target-feature=-crt-static"` plus `apk add alsa-lib
>   alsa-lib-dev`), which is Alpine-only.
> - See the site's
>   [Build from Source](https://sipnab.com/docs/build/#audio-on-musl-and-alpine)
>   page for both recipes.

## Install with your package manager

### Debian/Ubuntu (.deb)

Download the `.deb` for your architecture from the [latest release](https://github.com/NormB/sipnab/releases/latest).

- Install it with `apt`. It resolves the `libpcap0.8` runtime dependency.
- The `.deb` needs glibc >= 2.36, i.e. Debian 12+ / Ubuntu 23.04+.
- On older releases use the static musl tarball above.

Download and install the amd64 (x86_64) package. Set `VERSION` to the release
you want, e.g. 0.6.3, as in
[Download a release binary yourself](#download-a-release-binary-yourself):

- Set the version:

   ```bash
   VERSION=0.6.3
   ```

- Download the package:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab_${VERSION}_amd64.deb"
   ```

- Install it:

   ```bash
   sudo apt install "./sipnab_${VERSION}_amd64.deb"
   ```

On an arm64 (aarch64) host, take the arm64 package instead, with `VERSION` set
as above. Installing the wrong-architecture `.deb` over the right one leaves
you with a binary that does not run:

- Download the package:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab_${VERSION}_arm64.deb"
   ```

- Install it:

   ```bash
   sudo apt install "./sipnab_${VERSION}_arm64.deb"
   ```

The package installs `/usr/bin/sipnab`, the man page, and a systemd unit.

- It creates a `sipnab` system user for privilege dropping.
- On Ubuntu 24.04+ the dependency resolves to `libpcap0.8t64`.

The unit is not started for you. `sudo systemctl enable --now sipnab` starts a
capture on every interface as the `sipnab` user. The unit:

- uses only the two capabilities live capture needs,
- writes its log to the journal, and sends security alerts to syslog
  (`--syslog`),
- keeps the per-message stream out of the journal,
- serves metrics on `127.0.0.1:9090`.

The REST API stays off. Change any of that with a drop-in
(`sudo systemctl edit sipnab`). A package upgrade leaves the drop-in alone.
[Run sipnab as a service](run-as-a-service.md) shows how to check the unit
came up, drop-ins, and what to do when it does not start.

Each release publishes a standard package and a **`-noaudio`** package.

- The `-noaudio` package has no audio plugin and no ALSA dependency.
  - It has no live audio playback in the TUI.
  - It also lacks three features of the standard package: WASM plugins,
    Ogg Opus recordings and the fleet history store.
    `sipnab --version` lists the features of a binary.
  - It carries the vCon export from 0.5.253, with WAV recordings
    ([Export a call as a vCon](vcon.md)).
  - WAV export (`--export-audio`) works as in the standard package.
- From 0.5.233 the standard package ships the plugin and *recommends*
  `libasound2`. Releases from 0.5.118 to 0.5.232 did neither, so in those
  releases the two packages differ only in name. See
  [The audio plugin in Linux packages](#the-audio-plugin-in-linux-packages).

The headless amd64 (x86_64) package:

- Download the package:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab_${VERSION}_amd64-noaudio.deb"
   ```

- Install it:

   ```bash
   sudo apt install "./sipnab_${VERSION}_amd64-noaudio.deb"
   ```

The headless arm64 (aarch64) package, for arm64 hosts:

- Download the package:

   ```bash
   curl -LO "https://github.com/NormB/sipnab/releases/download/v$VERSION/sipnab_${VERSION}_arm64-noaudio.deb"
   ```

- Install it:

   ```bash
   sudo apt install "./sipnab_${VERSION}_arm64-noaudio.deb"
   ```

Alternatively, install the standard package with
`sudo apt install --no-install-recommends "./sipnab_${VERSION}_amd64.deb"`.

- This skips the ALSA packages while keeping the plugin on disk.
- Playback then works as soon as `libasound2` lands.

### RHEL/Fedora (.rpm)

`.rpm` packages ship per release for `x86_64` and `aarch64`. Each comes in a
standard and a `-noaudio` variant.

- The no-audio variant has no audio plugin and no `alsa-lib` weak
  dependency.
  - It has no live audio playback in the TUI.
  - It also lacks WASM plugins, Ogg Opus recordings and the
    fleet history store.
  - It carries the vCon export from 0.5.253, with WAV recordings
    ([Export a call as a vCon](vcon.md)).
- It is for headless servers, mirroring the `.deb` variants.

Download the package for your architecture and variant from the
[latest release](https://github.com/NormB/sipnab/releases/latest), then install
it with `dnf`, which also installs the `libpcap` it needs. Pick the line that
matches `uname -m` (`x86_64` or `aarch64`).

The standard package on an x86_64 host:

```bash
sudo dnf install ./sipnab-0.6.3-1.x86_64.rpm
```

The headless / no-ALSA variant on the same architecture:

```bash
sudo dnf install ./sipnab-0.6.3-1.x86_64-noaudio.rpm
```

The standard package on an aarch64 (arm64) host:

```bash
sudo dnf install ./sipnab-0.6.3-1.aarch64.rpm
```

The headless / no-ALSA variant on aarch64:

```bash
sudo dnf install ./sipnab-0.6.3-1.aarch64-noaudio.rpm
```

`rpm -i` does not fetch dependencies. On a host without libpcap it refuses:

```text
error: Failed dependencies:
	libpcap is needed by sipnab-0.5.232-1.aarch64
	libpcap.so.1()(64bit) is needed by sipnab-0.5.232-1.aarch64
```

`dnf` prints `Warning: skipped OpenPGP checks for 1 package from repository:
@commandline`: the packages carry no OpenPGP signature. Check the download
against `SHA256SUMS.txt` and its attestation instead, as in
[Verify a download is genuine](#verify-a-download-is-genuine).

The package installs `/usr/bin/sipnab`, the man page and the systemd unit, and
creates the `sipnab` user. It creates no `/etc/sipnab` directory. On Fedora
42, `sipnab --version` then prints:

```text
sipnab 0.5.232 (v0.5.232 a62a3ac2) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,bpf,vcon,opus,archive,g729
```

### Homebrew (macOS)

```bash
brew install NormB/tap/sipnab
```

Nobody ran this command for this page: no Mac was available to test it. The tap exists, as `NormB/homebrew-tap` with
`Formula/sipnab.rb`. Live capture on macOS needs root: see
[macOS](#macos).

From 0.5.294 the formula installs on Apple Silicon only. On an Intel Mac,
see [Intel Macs](#intel-macs).

## Build it from source

Only this section needs a toolchain. The installer, the release tarballs and the
packages all ship a finished binary.

**Before you build, you need:**

- **Rust 1.99+** — the toolchain the project builds and tests against.
- **libpcap headers** — `libpcap-dev` on Debian/Ubuntu, `libpcap-devel` on
  RHEL/Fedora. This is the one library sipnab links against.
- **pkg-config** — how the build finds libpcap.
- **cmake and a C compiler** — for `--features full`, whose `opus` feature
  compiles libopus from source and links it into the binary.

Two missing prerequisites stop the build late, after the dependencies have
compiled. Each failure below came from building tag v0.5.232 in the
`rust:1.99-slim-trixie` image:

| The build stops with | Missing | Fix |
|---|---|---|
| ``error: linking with `cc` failed: exit status: 1`` and, in the notes, `/usr/bin/ld: cannot find -lpcap: No such file or directory` | libpcap headers | `sudo apt install libpcap-dev pkg-config` (Debian, Ubuntu). On Fedora and RHEL the headers are `libpcap-devel` |
| ``error: failed to run custom build command for `opusic-sys v0.7.5` `` and ``is `cmake` not installed?`` | cmake, for `--features full` | `sudo apt install cmake` (Debian, Ubuntu) |

### Install from a checkout, with capabilities

`cargo install` has no post-install hook. So a source install leaves you to
run `--setup-caps` yourself. [`scripts/install-from-source.sh`](https://github.com/NormB/sipnab/blob/main/scripts/install-from-source.sh) does both:

- Clone the repository:

   ```bash
   git clone https://github.com/NormB/sipnab.git
   ```

- Change into it:

   ```bash
   cd sipnab
   ```

- Run the install script:

   ```bash
   ./scripts/install-from-source.sh --features full
   ```

The script does this:

- It runs `cargo install --path . --bin sipnab` (forwarding any arguments).
- Then on Linux it invokes the binary's own `--setup-caps`. So live capture
  works without `sudo`.
- Non-Linux platforms skip the capability step and point you at `sudo`.

This is a *source* install. It is distinct from the one-line installer at
<https://sipnab.com/install.sh>. That installer downloads a prebuilt release
binary and compiles nothing.

### Basic build (TUI only, default features)

- Clone the repository:

   ```bash
   git clone https://github.com/NormB/sipnab.git
   ```

- Change into it:

   ```bash
   cd sipnab
   ```

- Build the release binary:

   ```bash
   cargo build --release
   ```

- Copy it onto your `PATH`:

   ```bash
   sudo cp target/release/sipnab /usr/local/bin/
   ```

### Full-features build

```bash
cargo build --release --features full
```

### Debug build with logging

```bash
SIPNAB_LOG=trace cargo run -- -N -I test.pcap
```

## Verify a download is genuine

Every release artifact is checksummed, signed with sigstore build provenance,
and accompanied by a CycloneDX SBOM.

- The installer script verifies the sha256 for you.
- These steps are for manual downloads, mirrors, and anything that reached you
  by a route you did not choose.

**Checksum.** `SHA256SUMS.txt` covers every tarball, `.deb`, `.rpm`, symbol
file, and SBOM in the release:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

**Provenance.** A checksum only proves the file matches the list. It says
nothing about who produced the list. The attestation is cryptographic proof
that sipnab's own release workflow published the artifact, at a specific commit:

```bash
gh attestation verify "sipnab-$VERSION-x86_64-unknown-linux-gnu.tar.gz" \
    --repo NormB/sipnab
```

This is what detects a rehosted or tampered copy, including one served with a
matching checksum file.

On a terminal it ends with these lines, among others:

```text
✓ Verification succeeded!
The following 1 attestation matched the policy criteria
  - Signer workflow: .github/workflows/release.yml@refs/tags/v0.5.232
```

`gh` 2.102.0 printed nothing at all when its output went to a pipe or a file,
for a pass and for a failure alike. In a script, read the exit status instead:
`0` for a pass, `1` otherwise. A file whose bytes differ from the release has
no attestation at all, and `gh` reports that as a lookup failure:

```text
Error: HTTP 404: Not Found (https://api.github.com/repos/NormB/sipnab/attestations/sha256:9e7d72812c6ebd32e06af390adf104898dbc65c423c1ffa56ef58f0d4903a06b?per_page=30&predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1)
```

The `.deb` and `.rpm` packages carry the same attestation: run the command on
the package file.

**This needs `gh` 2.49 or newer.** Check with `gh --version`.

- The subcommand did not exist before then, and distributions lag.
- Ubuntu 24.04 ships 2.45. There the command prints
  `unknown command "attestation"` and the general help text to standard
  error, and exits 1.
- A script reading only the exit status sees a failed check, not a missing
  command: read the message before concluding the file is not the release.
- Install a current `gh` from <https://github.com/cli/cli/releases>.

**Signature and provenance files.** Releases after v0.5.231 attach two more
files. The release workflow makes both from its own short-lived GitHub
identity, with no stored signing key:

| File | What it is |
|------|------------|
| `SHA256SUMS.txt.sigstore.json` | a Sigstore signature over `SHA256SUMS.txt` |
| `sipnab-<version>.intoto.jsonl` | the build provenance above, as a file you can keep |

The signature proves the checksum list itself came from sipnab's release
workflow. Check it with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
before you trust the list:

```bash
cosign verify-blob SHA256SUMS.txt \
    --bundle SHA256SUMS.txt.sigstore.json \
    --certificate-identity-regexp '^https://github\.com/NormB/sipnab/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`Verified OK` means the list is genuine, and `sha256sum -c` above then
extends that to your download. That command works as written with cosign
3.1.4. cosign 2.4.1 rejects the bundle with `bundle does not contain cert for
verification, please provide public key`. Add `--new-bundle-format` there.

cosign names what failed:

- a list that differs from the one the release signed:
  `failed to verify signature: could not verify message: invalid signature when validating ASN.1 encoded signature`;
- a signature from another workflow or repository:
  `failed to verify certificate identity: no matching CertificateIdentity found`,
  followed by the identity it found.

With `--bundle`, `gh` reads the provenance
from the file instead of from GitHub's attestation API, so you can check a
copy of the release kept anywhere:

```bash
gh attestation verify "sipnab-$VERSION-x86_64-unknown-linux-gnu.tar.gz" \
    --bundle "sipnab-$VERSION.intoto.jsonl" --repo NormB/sipnab
```

**Dependencies.** Two CycloneDX SBOMs ship with each release:

| File | Covers |
|------|--------|
| `sipnab-<version>.cdx.json` | the `sipnab` binary |
| `sipnab-audio-<version>.cdx.json` | `libsipnab_audio.so`, the playback plugin |

Scan both files. The playback plugin is a separate library that the binary
loads at run time with `dlopen`. Its dependencies, `rodio`, `cpal` and `alsa`
among them, appear only in `sipnab-audio-<version>.cdx.json`.

Feed either to any CycloneDX-aware scanner:

```bash
grype "sbom:sipnab-$VERSION.cdx.json"      # trivy sbom and osv-scanner read it too
```

The release generates the binary SBOM for the `full,bpf` feature set, the
largest any published binary carries. It lists every dependency of every published binary,
and can list some that the binary you downloaded does not contain.

### Rebuild a release and compare it

A checksum and an attestation say where a binary came from. A rebuild says
what it contains.

- The `sipnab` binary in each Linux gnu tarball is reproducible. Building the
  release's tag yourself gives the same bytes.
- Compare the binary, not the tarball or a package. Those carry file times.
- The audio plugin beside the binary is not covered.
- This applies to 0.5.198 and later.

You need a git checkout of the tag, not a source tarball. The binary embeds
the commit hash and the tag, and a tarball has neither.

You also need the same toolchain the release used. For the gnu targets, that
is:

- the `rust:1-bookworm` image `release.yml` pins by digest,
- Rust 1.99.0,
- the eBPF nightly [`bpf/rust-toolchain.toml`](https://github.com/NormB/sipnab/blob/main/bpf/rust-toolchain.toml) names,
- and bpf-linker 0.11.0.

The release job's log shows each version it used.

- Check out the tag and install the pinned eBPF nightly:

   ```bash
   # Run all of these, in order.
   git clone https://github.com/NormB/sipnab && cd sipnab
   git checkout "v$VERSION"
   (cd bpf && rustup toolchain install)
   ```

- Build the way the release does, with the feature set the release gives
   that target (`full,bpf` for the gnu tarballs):

   ```bash
   SIPNAB_BPF_REQUIRED=1 bash scripts/reproducible-build.sh build x86_64-unknown-linux-gnu full,bpf
   ```

- Strip it the way the release does. The binary carries the symbol file's
   name, so use the release's name for it:

   ```bash
   bash scripts/split-debuginfo.sh target/x86_64-unknown-linux-gnu/release/sipnab \
       "sipnab-$VERSION-x86_64-unknown-linux-gnu"
   ```

- Compare it with the binary from the release tarball:

   ```bash
   bash scripts/reproducible-build.sh compare \
       target/x86_64-unknown-linux-gnu/release/sipnab "sipnab-$VERSION-x86_64-unknown-linux-gnu/sipnab"
   ```

   `identical` and a sha256 means the bytes match. Otherwise the script prints
   both hashes, where the files first differ, and the strings that differ.
   The usual cause is a different toolchain rather than a different source.

To check that the project's own build repeats, without a published binary to
compare against, use `check`. It builds a commit or tag twice in two
directories and compares the two:

```bash
SIPNAB_BPF_REQUIRED=1 bash scripts/reproducible-build.sh check \
    x86_64-unknown-linux-gnu full,bpf /tmp/sipnab-repro "v$VERSION"
```

The project runs that check weekly.
[Reproducible builds](internals/build-ci-release.md#reproducible-builds) says
what it covers and what a rebuild must hold fixed.

## Capture live traffic without root

Reading a pcap file needs no special permissions at all.

- Live capture (`sipnab -d <iface>` or the default `any` device) needs libpcap
  and raw-socket access.
- Rather than running the whole TUI as root, grant the binary the Linux
  capabilities once. Then run it as your normal user:

```bash
sudo sipnab --setup-caps
# equivalent to: sudo setcap cap_net_raw,cap_net_admin+ep $(command -v sipnab)
```

`--setup-caps` runs `setcap` on the sipnab binary and exits. It re-invokes
itself through `sudo` when not already root. After that, **run sipnab without
`sudo`**:

```bash
sipnab            # live capture works; no sudo needed
```

Prefer this to `sudo sipnab`.

- When started as root, sipnab opens the capture device. Then it drops
  privileges to an unprivileged user (`nobody` by default, or
  `--user <name>`).
- That dropped user usually **cannot read your home directory**.
- So the in-TUI file browser (`O`) comes up empty. It shows a
  "run without sudo" message explaining why.
- Running unprivileged with capabilities avoids this entirely.
- Re-run `--setup-caps` after each reinstall. Replacing the file clears its
  capabilities.

> macOS and other non-Linux platforms have no file capabilities. Run live
> capture under `sudo` there.

[Capture with the least privilege](least-privilege.md) goes further: the
privilege drop, a chroot, and the Landlock and seccomp confinement.

## Feature flags

sipnab uses Cargo feature flags to control optional capability. The default build includes `native`, `tui`, `audio`, and `metrics`.

| Feature | Description | Dependencies |
|---------|-------------|--------------|
| `native` | Live capture, file capture, output writers, signal handling, CLI parser. **Required (directly or transitively) by `tui`, `hep`, `metrics`, `api`, `mcp`, `mcp-http`, `plugins`, `bpf`, `vcon`, `opus`, `archive`, `g729` and `fleet-store`. Not required by `tls`, `audio`, or `wasm`.** Included by default. | `pcap`, `clap`, `clap_complete`, `env_logger`, `crossbeam-channel`, `libc`, `rustix`, `socket2`, `pcap-file`, `memmap2`, `tracing-subscriber`, `tracing-log`, `tempfile`, `sipnab-common` |
| `tui` | Interactive terminal UI (ratatui + crossterm). Included by default. A build without it has no terminal UI: every run is the run `-N` (`--no-tui`) asks for, so `sipnab -I capture.pcap` prints one line per SIP message, and the output flags need no `-N`. A run that gave neither `-N` nor an output flag says so in one line on standard error when standard error is a terminal. | `native`, `ratatui`, `crossterm`, `signal-hook`, `unicode-width`, `base64` |
| `audio` | RTP audio playback in the TUI. WAV export (`--export-audio`) does not need it. Included by default. Builds the separate `sipnab-audio` plugin (`libsipnab_audio.so`) that the binary `dlopen`s lazily; the binary itself does **not** link `libasound.so.2`. | `libloading`, `libc`, `rustix` (plugin: `rodio`) |
| `tls` | TLS/DTLS decryption and SRTP key extraction | `aws-lc-rs`, `rustls`, `rsa`, `aes`, `cbc`, `base64`, `libc`, `rustix` |
| `hep` | HEP v3 send + v1/v2/v3 receive (Homer Encapsulation Protocol) | `native`, `rustls`, `base64`, `aws-lc-rs` |
| `api` | REST API + Prometheus metrics endpoint, over HTTP or HTTPS. Runs on a background thread in the sipnab process, sharing its address space — not a separate OS process, so treat the bind address and API key accordingly. | `native`, `axum`, `tokio`, `base64`, `utoipa`, `rustls`, `tokio-rustls`, `aws-lc-rs`, `hyper`, `hyper-util`, `futures-core`, `http-body`, `tower`, `webpki`, `rcgen`, `sipnab-common/fleet` |
| `mcp` | Model Context Protocol server, stdio transport. Lets an AI agent, such as Claude Code or Claude Desktop, drive sipnab. | `native`, `tokio`, `rmcp`, `base64`, `aws-lc-rs` |
| `mcp-http` | MCP server over HTTP (Streamable-HTTP). Adds the `--mcp-transport http` option. | `mcp`, `api`, `rmcp/transport-streamable-http-server` |
| `metrics` | Standalone Prometheus `/metrics` server on a plain TCP listener and threads. Needs neither the `api` feature nor an async runtime. Included by default. | `native`, `base64`, `rustls`, `rcgen` |
| `plugins` | WASM plugin host (`--plugin`): runs third-party dialog detections in a sandbox that has no access to the sipnab process. | `native`, `wasmi` |
| `bpf` | eBPF TLS capture (`--uprobe-backend bpf`): reads SIP plaintext **and the peer addresses** with no key material. Needs a nightly toolchain and `bpf-linker` to build, and a kernel with `CONFIG_DEBUG_INFO_BTF` to run — without the linker the binary still builds, and `--uprobe-backend bpf` refuses at run time. | `native`, `aya`, `sipnab-bpf-types/pod` |
| `vcon` | vCon export: one observed dialog as an IETF conversation container, with the audio inline when the run retained it, or signed and encrypted when a `[[vcon.rule]]` sets `encrypt_to`. Not in the default build. Adds `--export-vcon`/`--vcon-out`, the `export_vcon` MCP tool and `GET /v1/dialogs/{call_id}/vcon`. | `native`, `base64`, `rustls`, `aws-lc-rs`, `webpki` |
| `opus` | Ogg Opus recordings in vCon containers (`audio_format = "opus"` on a `[[vcon.rule]]`). Compiles libopus from the source `opusic-sys` vendors and links it statically, so building it needs `cmake` and a C compiler; the binary needs no system libopus. In `full`; not in the static musl builds, which have no vCon export. | `vcon`, `opus` |
| `archive` | Password-protected ZIP and 7z input: `-I evidence.zip` reads the captures inside, stored, deflated, WinZip AES or ZipCrypto, and `-I evidence.7z` reads LZMA or LZMA2, AES-256 or not, without leaving a decrypted copy on disk. Adds `--archive-password-file`, `--archive-password-command`, `--archive-password-stdin`, `--archive-password` and `--archive-password-encoding`, and reads `SIPNAB_ARCHIVE_PASSWORD` and the systemd credential `archive-password`. | `native`, `zip`, `sevenz-rust2`, `unicode-normalization` |
| `g729` | G.729 Annex A decoding, with Annex B comfort noise, for WAV export, vCon recordings, the live audio route and the dead-air measurement. Adds `--g729-tables`, `[g729]`, and the `sipnab g729 install` and `sipnab g729 status` commands. sipnab ships no ITU-T table values: each host installs them with `sipnab g729 install`, described on the G.729 decoding page. Pure Rust, so in `full` and in the static musl builds. | `native`, `g729` (crates/g729), `aws-lc-rs`, `rustls`, `base64` |
| `fleet-store` | The history store of a fleet center (`sipnab fleet serve`): the call records members push, kept in sealed Parquet files, and `GET /v1/fleet/calls`. Adds nothing to a capture run. In `full`; not in the static musl builds or the `-noaudio` packages, where the `parquet` crate does not fit under the binary's size limit. "Keep call history at the center" on the fleet page is the how-to. | `api`, `parquet` |
| `full` | Everything: `native` + `tui` + `audio` + `tls` + `hep` + `api` + `mcp` + `mcp-http` + `metrics` + `plugins` + `vcon` + `opus` + `archive` + `g729` + `fleet-store` | all |
| `wasm` | WebAssembly target for in-browser pcap analysis | `wasm-bindgen`, `js-sys`, `web-sys`, `console_error_panic_hook` |

Build with specific features. For the TUI plus TLS decryption and nothing else:

```bash
cargo build --release --features tui,tls
```

For a headless capture host, with HEP listener, REST API, and MCP over HTTP,
and with no TUI and no audio:

```bash
cargo build --release --no-default-features --features native,hep,api,mcp,mcp-http
```

For everything:

```bash
cargo build --release --features full
```

`libasound.so.2` is an **optional** runtime dependency.

- The `audio` feature builds a separate plugin, `libsipnab_audio.so`.
  - The `.deb` installs it to `/usr/lib/sipnab/`.
  - Dev builds place it next to the binary.
- The `sipnab` binary `dlopen`s this plugin only when you actually play a
  stream.
- So an audio-enabled binary starts fine on a host without libasound.

If libasound (or the plugin) is missing, playback returns a clear error. You
can still export the stream to a WAV file (F2).

On Debian/Ubuntu the package carries `libasound2` as a `Recommends`. Install it for live playback. Only `libpcap0.8` is a hard dependency.
For a fully audio-free build, drop the `audio` feature. Then the plugin is not
built.

## Turn on the MCP server

To run sipnab as a Model Context Protocol server for an AI agent, such as
Claude Code or Claude Desktop, start with [MCP server](mcp.md).

- It covers the `mcp` and `mcp-http` features and a first working example.
- [Connect an AI agent to sipnab](mcp-deploy.md) covers running it on a
  server, including token-file generation and the systemd unit.

## Release profile

The release build uses LTO, a single codegen unit, and symbol stripping for a
small binary. It unwinds on panic, so sipnab can contain a panic in a
parser of untrusted input instead of ending the process. It compiles
line-table debug info:

```toml
[profile.release]
lto = true
codegen-units = 1
strip = true
panic = "unwind"
debug = "line-tables-only"
```

Target binary size (musl, stripped): <= 28 MiB. The release workflow checks the 28 MiB ceiling
against each published musl binary and refuses to publish a larger one.

A local `cargo build --release` strips the line tables at link time, so your
own build carries no symbols. A release keeps them in a separate file instead:
download the `.debug` file (Linux) or `.dSYM.zip` (macOS) that matches your
binary from the [release artifacts](#release-artifacts) to resolve the
addresses in a [crash report](troubleshoot-sipnab.md#send-us-a-crash-report) or a
core dump.

## Cross-compilation

sipnab uses [cross](https://github.com/cross-rs/cross) for cross-compilation. [`Cross.toml`](https://github.com/NormB/sipnab/blob/main/Cross.toml) lists the supported targets.

`cross` is a separate binary, so install it first:

```bash
cargo install cross
```

With that in place, build for aarch64 Linux:

```bash
cross build --release --features full --target aarch64-unknown-linux-gnu
```

Or for x86_64 Linux:

```bash
cross build --release --features full --target x86_64-unknown-linux-gnu
```

The cross images automatically install the required `libpcap-dev` headers for the target architecture.

## Run it in Docker

### Run from a pre-built image

The image is `ghcr.io/normb/sipnab`. Pin a release tag:

```bash
docker pull ghcr.io/normb/sipnab:0.6.3
```

The tags follow the [Docker workflow](https://github.com/NormB/sipnab/blob/main/.github/workflows/docker.yml):

| Tag | Points at |
|---|---|
| `0.6.3` | That release |
| `0.6` | The newest release in the 0.6 series |
| `latest` | The newest release. A pre-release tag such as `v0.2.0-beta` does not move it |
| `edge` | The newest commit on `main`, which can be ahead of every release |
| `sha-<commit>` | The image the push of that commit to `main` built |

Up to 0.5.245, `latest` followed `main`, as `edge` does now. Since 0.5.246
each release moves `latest` to itself.

Each tag has one writer. A release is two pushes of one commit, the merge to
`main` and then the `v*` tag, and each push builds an image of its own. The
tag push writes the version tags and `latest`. The push to `main` writes
`edge` and `sha-<commit>`. So `latest` and the version tag of the newest
release name the same digest, and `sha-<commit>` of that commit names the
other build. Up to 0.5.245 both pushes wrote `latest` and `sha-<commit>`, and
for 0.5.245 `latest` and `0.5.245` name different digests.

Every tag names a manifest list with a `linux/amd64` image and a
`linux/arm64` image. `docker pull` takes the one for the host. Check what a
tag holds, with `TAG` set to the tag:

```bash
# Run all of these, in order.
TAG=edge
docker buildx imagetools inspect "ghcr.io/normb/sipnab:$TAG"
```

The output lists a `Platform: linux/amd64` and a `Platform: linux/arm64`
manifest. Releases up to 0.5.245 are `linux/amd64` only: on an arm64 host
`docker pull` of one of them fails with `no matching manifest for
linux/arm64/v8 in the manifest list entries`. Use a newer tag, or a
[release tarball](#download-a-release-binary-yourself) or a package.

Read a capture file by mounting it:

```bash
docker run --rm -v /path/to/capture.pcap:/data/capture.pcap:ro \
  ghcr.io/normb/sipnab:0.6.3 -N -I /data/capture.pcap
```

- `--net=host` lets the container see the host's interfaces.
- A listener (`-L`, `--metrics`, `--api`) needs its port published, for
  example `-p 9060:9060/udp`, or `--net=host`.
- Mount a `sipnab.toml` at `/etc/sipnab/sipnab.toml` to configure it.
- The image holds the binary only. It carries no audio plugin, so live playback
  is unavailable; WAV export works.

Check where an image came from before you run it:

```bash
gh attestation verify oci://ghcr.io/normb/sipnab:0.6.3 --repo NormB/sipnab
```

It names the workflow and the ref that built the image. For `0.6.3` that is
`.github/workflows/docker.yml@refs/tags/v0.6.3`, and for `latest` the tag of
the newest release. For `edge` it is
`.github/workflows/docker.yml@refs/heads/main`. The workflow makes the
attestation for the digest of the manifest list, which is what the tag names.

#### Capture live traffic in the container

The image runs as the unprivileged user `sipnab`, and that user captures:
`docker run` with `--cap-add NET_RAW --cap-add NET_ADMIN` is enough, with no
`--user root`.

**Prerequisites:**

- An image newer than 0.5.245. In 0.5.245 and earlier the user `sipnab` cannot
  capture whatever `--cap-add` grants, and only `--user root` works (see
  Troubleshooting below).
- `--net=host`, to capture the host's interfaces rather than the container's
  own.

**Steps:**

Set `TAG` to the image tag, and start the container under the name `sipnab`:

```bash
# Run all of these, in order.
TAG=edge
docker run --rm --name sipnab --net=host --cap-add NET_RAW --cap-add NET_ADMIN \
  "ghcr.io/normb/sipnab:$TAG" -N -d eth0
```

How it works: `--cap-add` puts a capability in the container's bounding
set, but a process that is not root loses its permitted and effective
capabilities when it starts a program, unless the program file carries file
capabilities. The image's binary carries `cap_net_raw` and `cap_net_admin` as
permitted file capabilities (`setcap cap_net_raw,cap_net_admin+p`), so it
starts permitted whichever of the two the bounding set holds, and sipnab moves
them into its effective set before it does anything else. Without the
effective bit in the file, the image also starts when the bounding set lacks
one of them, so `docker run <image> --version` works under the default set
of a Docker container and under `--cap-drop ALL`.

**Verify:**

The log names the device the capture opened, here for `-d lo`:

```text
INFO sipnab::capture::live: Capturing on 'lo' (link_type=1, snaplen=65535)
```

Once the capture is open, sipnab has given both capabilities up: they open
the device, and nothing after needs them. From a second shell, while the
capture runs:

```bash
docker exec sipnab sh -c 'grep -hE "^Cap(Prm|Eff)" /proc/1/task/*/status | sort -u'
```

```text
CapEff:	0000000000000000
CapPrm:	0000000000000000
```

Each thread empties its own sets: the capture thread once it holds its
socket, the main thread a moment later. The `Capturing on 'lo'` line is what
proves the capabilities were there.

The output and the values above came from an arm64 image built from this
[`Dockerfile`](https://github.com/NormB/sipnab/blob/main/Dockerfile)'s runtime stage with a locally built binary, capturing `lo`.

**Troubleshooting:**

- **The capture fails with `Permission denied on 'lo'` and exit status 1.**
  The line after it names the cause sipnab found ([Live capture says
  Permission denied](troubleshoot-sipnab.md#live-capture-says-permission-denied)
  lists each one):

  - The container runs with `--cap-drop ALL`, or another policy that
    leaves `CAP_NET_RAW` out of the bounding set. Add `--cap-add NET_RAW`.
  - The image is 0.5.245 or earlier, whose binary has no file capabilities.
    Use a newer tag, or `--user root`: started as root, sipnab opens the
    capture and then drops to `nobody`.
  - A shell starts sipnab (`--entrypoint sh`)
    under `--security-opt no-new-privileges`. With no-new-privileges the
    shell holds no capabilities to pass on and the file capabilities cannot
    add any. Make sipnab the entrypoint. Started directly, it captures under
    no-new-privileges as well.
- **`--user root` still works.** sipnab then opens the capture and drops to
  `nobody`:

  ```text
  INFO sipnab::privilege: Dropped privileges to user 'nobody' (uid=65534, gid=65534)
  ```

### Build the Docker image locally

```bash
docker build -t sipnab .
```

The multi-stage Dockerfile uses `rust:1.99-slim-trixie` for the build stage and `debian:trixie-slim` for the runtime image.

- The runtime image adds `libpcap0.8t64`, `libasound2t64` and
  `ca-certificates`. The last puts Debian's CA bundle at
  `/etc/ssl/certs/ca-certificates.crt`, where sipnab looks for one, so a TLS
  client in the image trusts public certificate authorities without a CA
  file.
- It runs as a non-root `sipnab` user, and the binary carries
  `cap_net_raw,cap_net_admin+p` file capabilities so that user can capture
  (see [Capture live traffic in the container](#capture-live-traffic-in-the-container)).
- It builds for the host's own architecture, so this is also how to get an
  arm64 image.

## Platform notes

### Linux

Full capability.

- Live capture requires `CAP_NET_RAW` capability or root.
- Privilege dropping (`--user`) uses `setuid`/`setgid` after opening capture devices.

### macOS

TUI and pcap file analysis work fully.

- Live capture requires root or BPF device access.
- Install libpcap headers via Xcode Command Line Tools (included by default) or Homebrew.

Check the oldest macOS version a build supports. The release build, for Apple
Silicon, uses the Rust compiler's default for its target, and so does a build
from source. For an Intel build, which from 0.5.294 you make yourself
([Intel Macs](#intel-macs)):

```bash
rustc --print deployment-target --target x86_64-apple-darwin
```

```text
MACOSX_DEPLOYMENT_TARGET=10.12
```

For an Apple Silicon build:

```bash
rustc --print deployment-target --target aarch64-apple-darwin
```

```text
MACOSX_DEPLOYMENT_TARGET=11.0
```

### FreeBSD / other

The project does not build, test or publish sipnab for FreeBSD or other
platforms. Live capture there depends on the platform's libpcap.

## Check it worked

After installing, confirm sipnab is working. Print the version, which also
names the features in the binary:

```bash
sipnab --version
```

Print the full help, which lists every flag this build accepts:

```bash
sipnab --help
```

Open a capture file in the TUI, which is the quickest end-to-end test:

```bash
sipnab -I /path/to/capture.pcap
```

Or read the same file in CLI mode. It is non-interactive and shows the first
few SIP messages. `-N` streams one line per **message**, not per call:

```bash
sipnab -N -I /path/to/capture.pcap | head -5
```

For one line per **call** instead, ask for the report and suppress the message
stream:

```bash
sipnab -N -I /path/to/capture.pcap --report --no-cli-print | head -5
```

Print the version banner and the config sipnab loaded, which is what a bug
report wants:

```bash
sipnab -D
```

`--version` lists the Cargo features compiled into the binary. On a second
line it shows the libpcap it is running, e.g.

```text
sipnab 0.6.4 (<hash>) features: native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,bpf,vcon,opus,archive,g729,fleet-store
libpcap version 1.10.5 (with TPACKET_V3); alternate capture backends named: none
```

This is the fastest way to confirm a build carries the feature set
you expected (e.g. that `mcp-http` is present on a server build).

- The second line names the libpcap that decides whether a `netmap:` device
  can work. See
  [which capture backends an artifact can
  reach](#which-capture-backends-an-artifact-can-reach).
- `-V` prints only the first line.

The feature list differs by artifact. The example above is a `*-linux-gnu`
release binary on a Debian 13 host. That host's libpcap names no alternate
backend.

The `*-linux-gnu` binaries carry `bpf`, the uprobe backend that can report the
peer address a TLS session went out to.

- The static musl tarballs and the macOS builds do not carry it.
- On those, `--uprobe-tls` uses the `tracefs` backend. Its dialogs name a
  process rather than a peer.
- `--uprobe-backend bpf` exits with an error that names the missing `bpf`
  feature.

The musl tarballs also
omit `audio` (static musl has no `dlopen`).

A first non-interactive run looks like this. The capture is
[`tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap`](https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap) from the source repository: a
registration, an OPTIONS exchange, two refused subscriptions and one call. Each SIP message gets one line:
timestamp, source, destination, method or status line, transport:

```bash
sipnab -N -I Asterisk_ZFONE_XLITE.pcap | head -4
```

```text
07:12:49.978 192.168.10.41:13434 -> 192.168.10.2:5060 REGISTER UDP
07:12:49.978 192.168.10.2:5060 -> 192.168.10.41:13434 401 Unauthorized UDP
07:12:49.984 192.168.10.41:13434 -> 192.168.10.2:5060 REGISTER UDP
07:12:49.987 192.168.10.2:5060 -> 192.168.10.41:13434 OPTIONS UDP
```

`--report --no-cli-print` gives the per-call view of the same file instead:

```bash
sipnab -N -I Asterisk_ZFONE_XLITE.pcap --report --no-cli-print | head -4
```

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
M2NhZDAwZmYwZGNkYmZjYzQzYmY...   10009          10009          Registered   200    0s         4      -        -
6255692e34af33dd022daf7f531...   asterisk       10009          Completed    200    0s         2      -        -
```

Read two columns with care.

- The `Code` column is the final answer to the dialog's INVITE, or to the
  request that opened a dialog without one.
  - It skips an answered challenge.
  - So the `REGISTER` row shows the registrar's 200 and not its 401.
- `Duration` is the span from the dialog's first message to its last, not
  talk time.

## When something does not work

**The installer stops with a line that starts `sipnab-install: error:`.** The
rest of that line names the reason. The table under
[Install in one command](#install-in-one-command) lists each message with its
cause and fix.

**The shell cannot find `sipnab`.** `sh` prints `sipnab: not found` and bash
prints `sipnab: command not found`, both with exit status 127. The install
directory is not on your `PATH`. Run it by its full path, such as
`/usr/local/bin/sipnab --version`, or add the directory to `PATH`.

**`sipnab: error while loading shared libraries: libpcap.so.0.8: cannot open shared object file: No such file or directory`.**
The `-gnu` build loads `libpcap.so.0.8` when it starts, and the host has none.
The exit status is 127. Install
`libpcap0.8t64` (Debian 13, Ubuntu 24.04) or `libpcap0.8` (Debian 12). Or run the installer again: on a host without the
library it installs the static musl build. Fedora and RHEL have no package
that provides `libpcap.so.0.8`: use the `.rpm` package or the musl build
there.

**`Permission denied on 'eth0'. Grant capture capabilities once (Linux), then re-run without sudo:`**
Opening a network device needs privilege, and reading a file does not. sipnab
exits with status 1 and prints the commands that fix it. The first one,
`sipnab --setup-caps`, grants the two capture capabilities to the binary:
[Capture live traffic without root](#capture-live-traffic-without-root)
explains what it does. In a container, or under a service unit that sets
`NoNewPrivileges`, the line after `Permission denied` names that cause:
[Live capture says Permission denied](troubleshoot-sipnab.md#live-capture-says-permission-denied)
lists each one with its fix.

**A feature is missing.** `sipnab --version` lists the features in your
build. [Feature flags](#feature-flags) says what each one adds.

What ran: the two "not found" messages and the libpcap message came from
sipnab 0.5.244, built from source against glibc, in a Debian 13 container with
no libpcap, on 2026-11-10. The permission message came from the same build run
as an unprivileged user on Linux, with the device `lo`.

For any other message, look it up in the [error reference](errors.md).

## Upgrade sipnab

Upgrade the same way you installed. Each route below replaces the binary with
the newer release. It keeps your configuration.

**Before you upgrade, read the changelog.** sipnab is pre-1.0 and makes no
Semantic Versioning promise. Any release may change a flag, a config key or an
output format.

- [CHANGELOG.md](https://github.com/NormB/sipnab/blob/main/CHANGELOG.md)
  calls out each breaking change in the entry that carries it.
- It marks them **Breaking:** (entries up to 0.5.100 spell it `BREAKING:`).
- Search the entries between your version and the new one for that word.

**Only the latest release gets fixes**, security fixes included.

- There are no long-term support branches (see
  [SECURITY.md](https://github.com/NormB/sipnab/blob/main/SECURITY.md#supported-versions)).
- Upgrading is how you get a fix.

Check the version you run now, and again after the upgrade:

```bash
sipnab --version
```

### With the one-line installer

Run the installer again. It fetches the latest release and overwrites the
binary in place:

```bash
curl -fsSL https://sipnab.com/install.sh | sh
```

If you installed with `SIPNAB_INSTALL_DIR`, set it again. Otherwise the new
binary lands in `/usr/local/bin` beside the old one:

```bash
curl -fsSL https://sipnab.com/install.sh | SIPNAB_INSTALL_DIR="$HOME/.local/bin" sh
```

### From a release tarball

Repeat the download steps in
[Download a release binary yourself](#download-a-release-binary-yourself) with
`VERSION` set to the new release. The two install steps,
`sudo install -m 755` and `sudo install -m 644`, replace the old binary and the
old plugin.

### With a .deb package

Download the new `.deb` as in
[Install with your package manager](#install-with-your-package-manager).
Install it over the old one.
apt treats a newer version of an installed package as an upgrade:

```bash
sudo apt install "./sipnab_${VERSION}_amd64.deb"
```

`sudo dpkg -i` with the same file also upgrades. But it does not fetch a
missing dependency, which `apt` does.

### With an .rpm package

Use `rpm -U`, not `rpm -i`. `rpm -i` refuses a package that is already
installed. `-U` replaces the installed version:

```bash
sudo rpm -U "sipnab-${VERSION}-1.x86_64.rpm"
```

`dnf` does the same, and fetches a missing dependency too:

```bash
sudo dnf upgrade "./sipnab-${VERSION}-1.x86_64.rpm"
```

On aarch64, or for the `-noaudio` package, use that file's name, as listed in
[Install with your package manager](#install-with-your-package-manager).

### With Homebrew

```bash
brew upgrade NormB/tap/sipnab
```

### With cargo

Install the new version over the old one.

- `--force` replaces the installed binary.
- `--locked` builds with the exact dependency versions the release's own
  tests ran against:

```bash
cargo install sipnab --features full --locked --force
```

### From a source checkout

Fetch the latest code, then run the install script again, from the checkout:

```bash
git pull
```

```bash
./scripts/install-from-source.sh --features full
```

### In Docker

Pull the new release's tag, and use that tag in your `docker run` command:

```bash
docker pull ghcr.io/normb/sipnab:0.6.3
```

`latest` is the newest release, and `edge` is the newest `main` commit. See
[Run from a pre-built image](#run-from-a-pre-built-image).

### What an upgrade keeps, and what to redo

**Your configuration survives every route.** No package ships a configuration
file.

- The `.deb` creates an empty `/etc/sipnab` directory. The `.rpm` creates
  nothing there.
- An upgrade replaces only the files the package ships. So
  `/etc/sipnab/sipnab.toml` and `~/.config/sipnab/` stay as you left them.
- The installer, the tarball, Homebrew and cargo never touch either location.

**Capabilities do not survive a replaced binary.** If you granted live capture
without root, grant it again after the upgrade. Replacing the file clears its
capabilities (see
[Capture live traffic without root](#capture-live-traffic-without-root)):

```bash
sudo sipnab --setup-caps
```

The `.deb` and `.rpm` service unit needs no such step: it grants the
capabilities itself each time it starts.

**The package restarts a running service.** Both packages, from 0.5.245,
restart `sipnab.service` at the end of an upgrade when it is running, so it
runs the new binary. Neither starts a service that is not running. After an
upgrade by any other route, a running service keeps the old binary until you
restart it:

```bash
sudo systemctl restart sipnab
```

The package upgrade replaces the unit file too. Put your changes to the unit
in a drop-in (`sudo systemctl edit sipnab`). The upgrade leaves the drop-in
alone.

## Uninstall it

Remove sipnab the way you installed it. Every method below removes the binary
itself. The last part covers the files sipnab may have read but never created.

If you used the one-line installer, it copied the binary and, from a gnu or
macOS tarball, the audio plugin beside it, and nothing else. So deleting those
files is the whole uninstall:

```bash
sudo rm -f /usr/local/bin/sipnab /usr/local/bin/libsipnab_audio.so /usr/local/bin/libsipnab_audio.dylib
```

If you set `SIPNAB_INSTALL_DIR`, remove the copy there instead. `command -v`
answers where it actually is, which beats guessing:

```bash
command -v sipnab
```

On Debian or Ubuntu, remove the package. Its `prerm` script stops the
service and disables it, and its `postrm` script reloads systemd:

```bash
sudo apt remove sipnab
```

Check that the service no longer runs and is not enabled. Both commands should answer
`inactive` and `not-found` or `disabled`:

```bash
# Run all of these, in order.
systemctl is-active sipnab
systemctl is-enabled sipnab
```

The `.deb` of 0.5.244 and earlier had no `prerm` or `postrm`. A running sipnab
survived `apt remove` with its binary deleted, and the unit's enable link
stayed behind, pointing at a file that no longer existed. When removing such a
version, run `sudo systemctl disable --now sipnab` first. An upgrade does not
stop or disable the service: the new package's `postinst` restarts it when it
is running, so it runs the new binary.

What `apt remove` and `apt purge` both leave in place:

- the `sipnab` user;
- `/etc/sipnab` and anything in it;
- `/var/lib/sipnab`, the unit's state directory;
- drop-ins in `/etc/systemd/system/sipnab.service.d`.

Remove them yourself when you no longer need them:

```bash
# Run all of these, in order.
sudo rm -rf /etc/sipnab /var/lib/sipnab /etc/systemd/system/sipnab.service.d
sudo systemctl daemon-reload
sudo userdel sipnab
```

On RHEL or Fedora, the same: remove the package, whose `%preun` script
stops and disables the service, then remove what the package leaves:

```bash
sudo dnf remove sipnab
```

The `.rpm` of 0.5.244 and earlier had no `%preun`. For those, run
`sudo systemctl disable --now sipnab` first. An upgrade restarts a running
service, from the package's `%postun`, and leaves it enabled.

On macOS with Homebrew:

```bash
brew uninstall sipnab
```

If you installed with cargo:

```bash
cargo uninstall sipnab
```

**No run creates a configuration file on its own, so there is usually nothing
to clean up.**

- sipnab reads the first configuration file it finds:
  - the one named by `--config`,
  - then `$SIPNAB_CONFIG`,
  - `$XDG_CONFIG_HOME/sipnab/sipnab.toml` (by default
    `~/.config/sipnab/sipnab.toml`),
  - `~/.sipnabrc`,
  - and `/etc/sipnab/sipnab.toml`.
- It reads the credential files named by `--hep-auth-file`,
  `--mcp-token-file` and `--mcp-signing-key-file`.
- It writes none of those on its own. You do, if you want them.

Two TUI actions are the exception. Both need you to ask for them:

- `s` in the F10 column selector saves the layout to
  `[display] visible_columns`.
- With `[names] persist_to_config = true`, the `N` naming dialog saves
  mappings to `[names.manual]`.

Where they write:

- Either writes into the config file the run loaded, whichever of the five it
  was. It leaves the rest of the file, comments included, intact.
- With no file loaded, it creates the user config file and its directory
  (`$XDG_CONFIG_HOME/sipnab/sipnab.toml`, by default
  `~/.config/sipnab/sipnab.toml`).
- When the settings came from `/etc/sipnab/sipnab.toml`, sipnab refuses the
  save and says so on the status line.
  - A file of your own would hide every setting in it.
  - Copy that file to `~/.config/sipnab/sipnab.toml` first.
- The `N` dialog also keeps a mapping file at `~/.config/sipnab/hosts`
  whatever the config says.

Remove what you find there:

```bash
rm -rf ~/.config/sipnab
```

No package removes a system-wide config file, because none ships one.

- The `.deb` creates an empty `/etc/sipnab` directory. The `.rpm` creates
  nothing there.
- So a `sipnab.toml` you put in `/etc/sipnab` survives `apt remove`,
  `apt purge` and `dnf remove` alike.

Remove it yourself:

```bash
sudo rm -rf /etc/sipnab
```

## Report a security problem

Send a vulnerability report by email to `security@sipnab.com`, or through
GitHub's [private vulnerability reporting](https://github.com/NormB/sipnab/security/advisories/new),
never as a public issue. [The security policy](https://github.com/NormB/sipnab/blob/main/SECURITY.md)
says what to include, how long each stage takes, and which advisories the
project has published.

Scanners and researchers can read the same address from the site's
[RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html) file. You need an
HTTPS client such as `curl`, and nothing changes on your systems.

```bash
curl -sS https://sipnab.com/.well-known/security.txt
```

- The answer names `Contact: mailto:security@sipnab.com` and a `Policy` link
  to the security policy.
- Its `Expires` date is in the future. A date in the past means the file is
  stale: email the address above anyway, and say so in the report.

## Next steps

- [examples.md](examples.md) — copy-paste recipes for the most common tasks
- [keybindings.md](keybindings.md) — driving the interactive TUI
- [cli-reference.md](cli-reference.md) — every flag, for headless use
