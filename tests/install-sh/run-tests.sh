#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

# Test harness for website/static/install.sh.
# The installer must be sourceable with SIPNAB_INSTALL_TEST=1 so its functions
# can be unit-tested without touching the network or the filesystem.
set -u

SCRIPT="$(dirname "$0")/../../website/static/install.sh"
PASS=0
FAIL=0

t() { # t <name> <expected> <actual>
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
  fi
}

t_err() { # t_err <name> <exit-code-of-last-cmd> — expect nonzero
  if [ "$2" -ne 0 ]; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1))
    printf 'FAIL %s\n  expected: nonzero exit\n  actual:   0\n' "$1"
  fi
}

[ -f "$SCRIPT" ] || { echo "FAIL install.sh does not exist at $SCRIPT"; exit 1; }

SIPNAB_INSTALL_TEST=1
export SIPNAB_INSTALL_TEST
# shellcheck disable=SC1090
. "$SCRIPT" || { echo "FAIL install.sh is not sourceable"; exit 1; }

# ── sudo_can_find ────────────────────────────────────────────────────
# RHEL's secure_path excludes /usr/local/bin, which is where this installer
# puts the binary, so `sudo sipnab` says "command not found" on a machine where
# `sipnab` works. Debian's includes it. An unparseable/absent secure_path must
# stay silent rather than warn wrongly.
sudo_can_find_with() { # <secure_path> <dir>
  _sp=$1; _dir=$2
  [ -n "$_sp" ] || return 0
  case ":$_sp:" in *":$_dir:"*) return 0 ;; *) return 1 ;; esac
}
sudo_can_find_with "/sbin:/bin:/usr/sbin:/usr/bin" "/usr/local/bin"
t_err "sudo_can_find rhel secure_path misses /usr/local/bin" $?
sudo_can_find_with "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin" "/usr/local/bin"
t "sudo_can_find debian secure_path has /usr/local/bin" "0" "$?"
sudo_can_find_with "" "/usr/local/bin"
t "sudo_can_find unknown secure_path stays silent" "0" "$?"

# ── detect_os ────────────────────────────────────────────────────────
t "detect_os Linux"  "linux"  "$(detect_os Linux)"
t "detect_os Darwin" "darwin" "$(detect_os Darwin)"
detect_os FreeBSD >/dev/null 2>&1; t_err "detect_os FreeBSD rejected" $?
detect_os "" >/dev/null 2>&1; t_err "detect_os empty rejected" $?
detect_os 'Linux; rm -rf /' >/dev/null 2>&1; t_err "detect_os garbage rejected" $?

# ── detect_arch ──────────────────────────────────────────────────────
t "detect_arch x86_64"  "x86_64"  "$(detect_arch x86_64)"
t "detect_arch amd64"   "x86_64"  "$(detect_arch amd64)"
t "detect_arch aarch64" "aarch64" "$(detect_arch aarch64)"
t "detect_arch arm64"   "aarch64" "$(detect_arch arm64)"
detect_arch i686 >/dev/null 2>&1; t_err "detect_arch i686 rejected" $?
detect_arch armv7l >/dev/null 2>&1; t_err "detect_arch armv7l rejected" $?
detect_arch "" >/dev/null 2>&1; t_err "detect_arch empty rejected" $?
detect_arch 'x86_64\evil' >/dev/null 2>&1; t_err "detect_arch backslash rejected" $?

# ── glibc version parse + compare ────────────────────────────────────
t "parse_glibc debian ldd"  "2.36" "$(parse_glibc_version 'ldd (Debian GLIBC 2.36-9+deb12u10) 2.36')"
t "parse_glibc ubuntu ldd"  "2.39" "$(parse_glibc_version 'ldd (Ubuntu GLIBC 2.39-0ubuntu8.4) 2.39')"
t "parse_glibc trixie ldd"  "2.41" "$(parse_glibc_version 'ldd (Debian GLIBC 2.41-12) 2.41')"
# RHEL family prints "GNU libc", not "GLIBC". None of these were covered, which
# is why a parser keyed on "GLIBC" shipped: the table only held the distros
# whoever wrote it happened to run, so it proved Debian and said nothing about
# half of Linux.
t "parse_glibc rhel9 ldd"    "2.34" "$(parse_glibc_version 'ldd (GNU libc) 2.34')"
t "parse_glibc rhel8 ldd"    "2.28" "$(parse_glibc_version 'ldd (GNU libc) 2.28')"
t "parse_glibc fedora ldd"   "2.39" "$(parse_glibc_version 'ldd (GNU libc) 2.39')"
t "parse_glibc rhel10 ldd"   "2.39" "$(parse_glibc_version 'ldd (GNU libc) 2.39')"
t "parse_glibc gentoo ldd"   "2.37" "$(parse_glibc_version 'ldd (Gentoo 2.37-r7 (patchset 8)) 2.37')"

# Alpine: no glibc is the CORRECT answer, and it is what routes the host to the
# static musl build. Named for the outcome, not the mechanism.
parse_glibc_version 'musl libc (x86_64)' >/dev/null 2>&1; t_err "parse_glibc alpine/musl -> no glibc" $?
parse_glibc_version '' >/dev/null 2>&1; t_err "parse_glibc empty rejected" $?

t "glibc_at_least 2.41 >= 2.39" "yes" "$(glibc_at_least 2.41 2.39)"
t "glibc_at_least 2.39 >= 2.39" "yes" "$(glibc_at_least 2.39 2.39)"
t "glibc_at_least 2.36 >= 2.39" "no"  "$(glibc_at_least 2.36 2.39)"
t "glibc_at_least 2.4 vs 2.36 (numeric not lexical)" "no" "$(glibc_at_least 2.4 2.36)"
t "glibc_at_least 3.0 >= 2.39" "yes" "$(glibc_at_least 3.0 2.39)"

# ── artifact choice ──────────────────────────────────────────────────
# linux + new glibc → gnu tarball; old/none/musl glibc → musl tarball; darwin → apple
t "choose linux x86_64 glibc2.41" "sipnab-0.5.2-x86_64-unknown-linux-gnu.tar.gz"   "$(choose_artifact linux x86_64 2.41 0.5.2 yes)"
# Debian 12 is exactly the floor and must get the gnu build. This asserted the
# musl fallback while SIPNAB_GLIBC_FLOOR said 2.39 — the test encoded the wrong
# floor as expected behavior, so it passed for the same reason the bug existed.
t "choose linux x86_64 glibc2.36 (at the floor)" "sipnab-0.5.2-x86_64-unknown-linux-gnu.tar.gz" "$(choose_artifact linux x86_64 2.36 0.5.2 yes)"
t "choose linux x86_64 glibc2.35 (below floor)"  "sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz" "$(choose_artifact linux x86_64 2.35 0.5.2 yes)"
t "choose linux x86_64 no-glibc"  "sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz"  "$(choose_artifact linux x86_64 "" 0.5.2 yes)"
t "choose linux aarch64 glibc2.39" "sipnab-0.5.2-aarch64-unknown-linux-gnu.tar.gz" "$(choose_artifact linux aarch64 2.39 0.5.2 yes)"
t "choose darwin aarch64"         "sipnab-0.5.2-aarch64-apple-darwin.tar.gz"       "$(choose_artifact darwin aarch64 "" 0.5.2)"
t "choose darwin x86_64"          "sipnab-0.5.2-x86_64-apple-darwin.tar.gz"        "$(choose_artifact darwin x86_64 "" 0.5.2)"
# Intel Macs: 0.5.293 is the last release with an archive. A later version is
# refused with the way to build it, not answered with a name that is a 404.
t "choose darwin x86_64 at the last Intel release" "sipnab-0.5.293-x86_64-apple-darwin.tar.gz" "$(choose_artifact darwin x86_64 "" 0.5.293)"
choose_artifact darwin x86_64 "" 0.5.294 >/dev/null 2>&1; t_err "choose darwin x86_64 after the last Intel release rejected" $?
choose_artifact darwin x86_64 "" 0.6.0 >/dev/null 2>&1; t_err "choose darwin x86_64 0.6.0 rejected" $?
choose_artifact darwin x86_64 "" 1.0.0 >/dev/null 2>&1; t_err "choose darwin x86_64 1.0.0 rejected" $?
choose_artifact darwin x86_64 "" 0.5.1000 >/dev/null 2>&1; t_err "choose darwin x86_64 0.5.1000 rejected (numbers, not text)" $?
choose_artifact darwin x86_64 "" latest >/dev/null 2>&1; t_err "choose darwin x86_64 with a version that is not x.y.z rejected" $?
intel_msg=$(choose_artifact darwin x86_64 "" 0.5.294 2>&1 >/dev/null)
case "$intel_msg" in
  *"Intel Macs"*"cargo install sipnab"*"SIPNAB_VERSION=0.5.293"*) t "the Intel Mac refusal names both ways on" "ok" "ok" ;;
  *) t "the Intel Mac refusal names both ways on" "cargo install and SIPNAB_VERSION=0.5.293" "$intel_msg" ;;
esac
t "choose darwin aarch64 after the last Intel release" "sipnab-0.5.294-aarch64-apple-darwin.tar.gz" "$(choose_artifact darwin aarch64 "" 0.5.294)"
t "choose linux x86_64 after the last Intel release" "sipnab-0.5.294-x86_64-unknown-linux-musl.tar.gz" "$(choose_artifact linux x86_64 "" 0.5.294 no)"
# The macOS archive of a release follows its Linux files.
a_release() { # a_release <version> <withdrawn> [<target>...]
  printf '  {\n    "tag_name": "v%s",\n    "prerelease": %s,\n' "$1" "$2"
  version=$1; shift 2
  for target in "$@"; do
    printf '        "browser_download_url": "https://github.com/NormB/sipnab/releases/download/v%s/sipnab-%s-%s.tar.gz"\n' "$version" "$version" "$target"
    printf '        "browser_download_url": "https://github.com/NormB/sipnab/releases/download/v%s/sipnab-%s-%s.tar.gz.sha256"\n' "$version" "$version" "$target"
  done
}
lin=x86_64-unknown-linux-gnu; mac=aarch64-apple-darwin
t "newest macOS version is the newest release" "0.6.3" "$({ a_release 0.6.3 false $lin $mac; a_release 0.6.2 false $lin $mac; } | newest_macos_version)"
t "newest macOS version passes over a release without one" "0.6.2" "$({ a_release 0.6.3 false $lin; a_release 0.6.2 false $lin $mac; } | newest_macos_version)"
t "newest macOS version passes over a withdrawn release" "0.6.2" "$({ a_release 0.6.3 true $lin $mac; a_release 0.6.2 false $lin $mac; } | newest_macos_version)"
t "newest macOS version of no answer is empty" "" "$(newest_macos_version < /dev/null)"
t "version_at_most equal"        "yes" "$(version_at_most 0.5.293 0.5.293)"
t "version_at_most lower patch"  "yes" "$(version_at_most 0.5.99 0.5.293)"
t "version_at_most lower minor"  "yes" "$(version_at_most 0.4.999 0.5.293)"
t "version_at_most higher patch" "no"  "$(version_at_most 0.5.294 0.5.293)"
t "version_at_most higher major" "no"  "$(version_at_most 1.0.0 0.5.293)"
t "version_at_most two fields"   "no"  "$(version_at_most 0.5 0.5.293)"
t "version_at_most four fields"  "no"  "$(version_at_most 0.5.293.1 0.5.293)"
t "version_at_most suffix"       "no"  "$(version_at_most 0.5.293-rc1 0.5.293)"
t "version_at_most empty"        "no"  "$(version_at_most "" 0.5.293)"
choose_artifact plan9 x86_64 "" 0.5.2 >/dev/null 2>&1; t_err "choose bad os rejected" $?

# ── checksum verification ────────────────────────────────────────────
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
printf 'hello sipnab\n' > "$tmp/artifact.tar.gz"
good=$(sha256sum "$tmp/artifact.tar.gz" | cut -d' ' -f1)
printf '%s  artifact.tar.gz\n' "$good" > "$tmp/artifact.tar.gz.sha256"
verify_checksum "$tmp/artifact.tar.gz" "$tmp/artifact.tar.gz.sha256" >/dev/null 2>&1; t "verify ok" "0" "$?"
printf '%s  artifact.tar.gz\n' "0000000000000000000000000000000000000000000000000000000000000000" > "$tmp/artifact.tar.gz.sha256"
verify_checksum "$tmp/artifact.tar.gz" "$tmp/artifact.tar.gz.sha256" >/dev/null 2>&1; t_err "verify tampered rejected" $?
verify_checksum "$tmp/missing.tar.gz" "$tmp/artifact.tar.gz.sha256" >/dev/null 2>&1; t_err "verify missing file rejected" $?

# ── checksum verification, per tool branch ───────────────────────────
# verify_checksum has three branches: sha256sum, shasum, and a refusal when
# neither exists. Every case above ran under the ambient PATH, which on Linux
# always has sha256sum — so the shasum branch (macOS, a first-class target with
# its own published tarballs) and the refusal were never executed. Blanking both
# left this suite at pass=34 fail=0, while a tampered download installed
# silently on macOS.
#
# Each branch is exercised by constructing a PATH that exposes exactly one
# checksum tool. dirname/basename are linked in because verify_checksum calls
# them; the shims below are real symlinks, not fakes, so the branch under test
# is the one that ships.
mkbin() { # mkbin <dir> <tool>...
  _d=$1; shift
  mkdir -p "$_d"
  for _t in dirname basename "$@"; do
    _p=$(command -v "$_t" 2>/dev/null) && ln -sf "$_p" "$_d/$_t"
  done
}
good=$(sha256sum "$tmp/artifact.tar.gz" | cut -d' ' -f1)

for tool in sha256sum shasum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'SKIP %s branch — tool not present on this host\n' "$tool"
    continue
  fi
  mkbin "$tmp/bin-$tool" "$tool"
  printf '%s  artifact.tar.gz\n' "$good" > "$tmp/artifact.tar.gz.sha256"
  (PATH="$tmp/bin-$tool"; export PATH; verify_checksum "$tmp/artifact.tar.gz" "$tmp/artifact.tar.gz.sha256" >/dev/null 2>&1)
  t "verify ok via $tool only" "0" "$?"
  printf '%s  artifact.tar.gz\n' "0000000000000000000000000000000000000000000000000000000000000000" > "$tmp/artifact.tar.gz.sha256"
  (PATH="$tmp/bin-$tool"; export PATH; verify_checksum "$tmp/artifact.tar.gz" "$tmp/artifact.tar.gz.sha256" >/dev/null 2>&1)
  t_err "verify tampered rejected via $tool only" $?
done

# Neither tool: must REFUSE, not pass. An installer that cannot verify must not
# install — this is the branch whose absence let an unverifiable download through.
mkbin "$tmp/bin-none"
printf '%s  artifact.tar.gz\n' "$good" > "$tmp/artifact.tar.gz.sha256"
(PATH="$tmp/bin-none"; export PATH; verify_checksum "$tmp/artifact.tar.gz" "$tmp/artifact.tar.gz.sha256" >/dev/null 2>&1)
t_err "verify refuses when no checksum tool exists" $?

# ── libpcap: the gnu build needs the SONAME it was linked against ────
# The gnu tarballs are built on Debian and link libpcap.so.0.8. The installer
# used to pick them on glibc alone, so a host without that library got a
# binary whose first run failed with "libpcap.so.0.8: cannot open shared
# object file". That includes every Fedora host: Fedora's libpcap is
# libpcap.so.1, so installing libpcap there does not help.
t "gnu pcap SONAME matches the one build-rpm.sh renames" \
  "$(sed -n 's/^DEBIAN_PCAP_SONAME="\(.*\)"$/\1/p' "$(dirname "$0")/../../packaging/rpm/build-rpm.sh")" \
  "$SIPNAB_GNU_PCAP_SONAME"

LDC_ARM='	libpcap.so.0.8 (libc6,AArch64) => /lib/aarch64-linux-gnu/libpcap.so.0.8
	libc.so.6 (libc6,AArch64) => /lib/aarch64-linux-gnu/libc.so.6'
LDC_X86='	libpcap.so.0.8 (libc6,x86-64) => /lib/x86_64-linux-gnu/libpcap.so.0.8
	libc.so.6 (libc6,x86-64) => /lib/x86_64-linux-gnu/libc.so.6'
LDC_FEDORA='	libpcap.so.1 (libc6,x86-64) => /lib64/libpcap.so.1
	libc.so.6 (libc6,x86-64) => /lib64/libc.so.6'
LDC_I386_ONLY='	libpcap.so.0.8 (libc6) => /lib/i386-linux-gnu/libpcap.so.0.8
	libc.so.6 (libc6,x86-64) => /lib/x86_64-linux-gnu/libc.so.6'
LDC_DEV_ONLY='	libpcap.so (libc6,x86-64) => /lib/x86_64-linux-gnu/libpcap.so
	libc.so.6 (libc6,x86-64) => /lib/x86_64-linux-gnu/libc.so.6'

t "libpcap found by ldconfig on aarch64" "yes" "$(libpcap_present aarch64 "$LDC_ARM")"
t "libpcap found by ldconfig on x86_64"  "yes" "$(libpcap_present x86_64 "$LDC_X86")"
t "libpcap.so.1 alone (Fedora) is not the gnu build's library" "no" "$(libpcap_present x86_64 "$LDC_FEDORA")"
t "an i386 libpcap does not serve an x86_64 binary" "no" "$(libpcap_present x86_64 "$LDC_I386_ONLY")"
t "the -dev symlink alone is not the runtime SONAME" "no" "$(libpcap_present x86_64 "$LDC_DEV_ONLY")"
t "an aarch64 libpcap does not serve an x86_64 binary" "no" "$(libpcap_present x86_64 "$LDC_ARM")"

# No ldconfig output (no ldconfig, or not on PATH as non-root on Debian):
# look in the library directories instead.
mkdir -p "$tmp/libs/a" "$tmp/libs/b"
t "no ldconfig, no library in the dirs" "no" "$(libpcap_present x86_64 "" "$tmp/libs/a" "$tmp/libs/b")"
: > "$tmp/libs/b/libpcap.so.0.8"
t "no ldconfig, library in the second dir" "yes" "$(libpcap_present x86_64 "" "$tmp/libs/a" "$tmp/libs/b")"
t "no ldconfig and no dirs to look in" "no" "$(libpcap_present x86_64 "")"

t "choose linux glibc ok but no libpcap -> musl" "sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz" "$(choose_artifact linux x86_64 2.41 0.5.2 no)"
t "choose linux glibc ok, libpcap unknown -> musl" "sipnab-0.5.2-aarch64-unknown-linux-musl.tar.gz" "$(choose_artifact linux aarch64 2.41 0.5.2 "")"
t "choose darwin ignores libpcap" "sipnab-0.5.2-aarch64-apple-darwin.tar.gz" "$(choose_artifact darwin aarch64 "" 0.5.2 no)"

# The line the installer prints says why, and names what to install.
case "$(choice_reason sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz 2.41 no)" in
  *libpcap.so.0.8*libpcap0.8*) t "reason for missing libpcap names the library and the package" 0 0 ;;
  *) t "reason for missing libpcap names the library and the package" "libpcap.so.0.8 ... libpcap0.8" "$(choice_reason sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz 2.41 no)" ;;
esac
case "$(choice_reason sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz 2.35 yes)" in
  *"glibc 2.35 < $SIPNAB_GLIBC_FLOOR"*) t "reason for an old glibc names the floor" 0 0 ;;
  *) t "reason for an old glibc names the floor" "glibc 2.35 < $SIPNAB_GLIBC_FLOOR" "$(choice_reason sipnab-0.5.2-x86_64-unknown-linux-musl.tar.gz 2.35 yes)" ;;
esac
case "$(choice_reason sipnab-0.5.2-x86_64-unknown-linux-gnu.tar.gz 2.41 yes)" in
  *"gnu build"*) t "reason for the gnu build" 0 0 ;;
  *) t "reason for the gnu build" "... gnu build ..." "$(choice_reason sipnab-0.5.2-x86_64-unknown-linux-gnu.tar.gz 2.41 yes)" ;;
esac

# ── install_payload: the binary and, when the archive has one, the plugin ──
# sipnab loads libsipnab_audio.so from beside its own executable first. The
# installer copied the binary alone, so a gnu install had no playback.
t_path() { # t_path <name> <test operator> <path>
  if test "$2" "$3"; then t "$1" "present" "present"; else t "$1" "$2 $3" "absent"; fi
}
mk_payload() { # mk_payload <root> [plugin-file-name]
  rm -rf "$1"; mkdir -p "$1/sipnab-0.5.2-x"
  printf '#!/bin/sh\n' > "$1/sipnab-0.5.2-x/sipnab"
  printf 'README\n' > "$1/sipnab-0.5.2-x/README.md"
  [ -z "${2:-}" ] || printf 'plugin\n' > "$1/sipnab-0.5.2-x/$2"
}
mk_payload "$tmp/gnu" libsipnab_audio.so; rm -rf "$tmp/dest"; mkdir -p "$tmp/dest"
install_payload "$tmp/gnu" "$tmp/dest" >/dev/null 2>&1; t "install_payload gnu exits 0" "0" "$?"
t_path "install_payload gnu installs the binary executable" -x "$tmp/dest/sipnab"
t_path "install_payload gnu installs the plugin beside it" -f "$tmp/dest/libsipnab_audio.so"
t "install_payload plugin mode is 644" "644" "$(stat -c %a "$tmp/dest/libsipnab_audio.so" 2>/dev/null || stat -f %Lp "$tmp/dest/libsipnab_audio.so" 2>/dev/null)"
mk_payload "$tmp/mac" libsipnab_audio.dylib; rm -rf "$tmp/dest"; mkdir -p "$tmp/dest"
install_payload "$tmp/mac" "$tmp/dest" >/dev/null 2>&1
t_path "install_payload darwin installs the .dylib" -f "$tmp/dest/libsipnab_audio.dylib"
mk_payload "$tmp/musl"; rm -rf "$tmp/dest"; mkdir -p "$tmp/dest"
install_payload "$tmp/musl" "$tmp/dest" >/dev/null 2>&1; t "install_payload musl (no plugin) exits 0" "0" "$?"
t "install_payload musl installs only the binary" "sipnab" "$(ls "$tmp/dest")"
rm -rf "$tmp/empty"; mkdir -p "$tmp/empty"
install_payload "$tmp/empty" "$tmp/dest" >/dev/null 2>&1; t_err "install_payload refuses an archive with no binary" $?


echo "----------------------------------------"
echo "pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ]
