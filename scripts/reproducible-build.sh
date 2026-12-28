#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
#
# Build sipnab's release binary so that the same commit gives the same bytes,
# and check that it does.
#
# Usage:
#   reproducible-build.sh --rustflags
#       the rustc path remaps, to APPEND to RUSTFLAGS
#   reproducible-build.sh --cflags
#       the same remaps as C compiler -ffile-prefix-map flags
#   reproducible-build.sh --link-flags <target-triple>
#       the rustc flags that make <target-triple>'s link smaller, on one line;
#       nothing for a target that has none
#   reproducible-build.sh build <target-triple> <features> [cargo|cross]
#       the release build: `cargo build --release --locked` (or `cross build`)
#       of the sipnab binary for <target-triple> with exactly <features>, with
#       the symbol-split flags, the remaps and the link flags appended to
#       RUSTFLAGS, the C
#       prefix maps appended to CFLAGS, and SOURCE_DATE_EPOCH set to the
#       commit time. release.yml builds through this.
#   reproducible-build.sh check <target-triple> <features> <workdir> [<rev>]
#       clone <rev> (default HEAD; a release tag works) into <workdir>/a and <workdir>/b, build each with `build`,
#       the second with its own CARGO_HOME, split each with the same stem, and
#       compare the stripped binaries and symbol files byte for byte. Exits
#       non-zero, with evidence, when they differ. <workdir> is deleted on
#       success; kept on failure for inspection.
#   reproducible-build.sh copy <a|b> <target-triple> <features> <workdir> [<rev>]
#       one of the two builds of `check`: leaves the split files in
#       <workdir>/a-dist or <workdir>/b-dist. reproducible.yml makes the two on
#       two runners at once and compares them after.
#   reproducible-build.sh compare <file-a> <file-b>
#       the verdict `check` uses: exit 0 when identical, else 1 and evidence
#
# Why: OpenSSF Silver `build_repeatable` asks that the project can repeat the
# build of a release and get the same bytes. Measured 2026-09-30 on aarch64,
# two release builds of one commit in two directories differed, from four
# causes this script and build.rs now remove:
#
#   1. mimalloc's C source embeds __DATE__ and __TIME__. SOURCE_DATE_EPOCH,
#      set to the commit time, fixes both.
#   2. The eBPF object build.rs embeds keeps its debug info (the loader needs
#      the BTF), and the BTF named the checkout, `$CARGO_HOME` and the nightly's
#      rust-src by absolute path. Remapped: the remaps below reach the nested
#      eBPF build because build.rs forwards them (build_script/bpf_flags.rs).
#   3. Rust panic locations in registry crates name `$CARGO_HOME/registry/src`,
#      and every C object (ring, mimalloc) names it in its DWARF. The DWARF is
#      stripped from what ships, but the GNU build ID the linker writes into
#      the binary is a hash over the whole output, DWARF included, and the
#      symbol file's CRC is in `.gnu_debuglink`. Remapped for rustc here and
#      for the C compiler through CFLAGS.
#   4. The eBPF object's mangled symbols carried a hash of the absolute path of
#      crates/sipnab-bpf-types, because cargo hashes a path dependency outside
#      the workspace root by absolute path. bpf/Cargo.toml reaches it through
#      the symlink bpf/sipnab-bpf-types instead, inside its workspace root.
#
# Not causes, checked: sipnab's Rust code embeds no build time and no absolute
# path of its own (`file!()` in the workspace is relative); the commit hash and tag it
# embeds are the same for every build of one commit, provided the build runs
# in a git checkout of that commit (a tarball without .git embeds none).
#
# What a rebuild must hold fixed besides the source: the Rust toolchain
# (1.99.0), the eBPF nightly (bpf/rust-toolchain.toml), bpf-linker (0.11.0,
# pinned by sha256 in release.yml), and the linker and C compiler, which for
# the gnu targets come from the rust:1-bookworm image release.yml pins by
# digest. docs/internals/build-ci-release.md "Reproducible builds" says how.

set -euo pipefail

die() { printf 'reproducible-build: %s\n' "$*" >&2; exit 1; }

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)

# THE rule: every prefix that varies between builders, and the fixed name it
# is rewritten to. Both flag forms below derive from this list, so the Rust
# and C halves cannot disagree. The checkout is `pwd -P` because rustc sees
# the directory cargo runs in as the kernel reports it, symlinks resolved.
# `$CARGO_HOME` exactly as cargo will read it from the environment.
remap_pairs() {
  local cargo_home="${CARGO_HOME:-$HOME/.cargo}" p
  for p in "$ROOT" "$cargo_home"; do
    case "$p" in
      *[[:space:]]*) die "cannot remap '$p': a path containing whitespace cannot travel in RUSTFLAGS, which cargo splits on whitespace. Build from a path without it." ;;
    esac
  done
  # The checkout is listed LAST: rustc applies the last matching remap, so a
  # checkout inside CARGO_HOME (or the reverse) still gets its own name.
  printf '%s=/cargo\n' "$cargo_home"
  printf '%s=/sipnab\n' "$ROOT"
}

rustflags() {
  local pairs out="" p
  pairs=$(remap_pairs)
  for p in $pairs; do out="${out:+$out }--remap-path-prefix=$p"; done
  printf '%s\n' "$out"
}

cflags() {
  local pairs out="" p
  pairs=$(remap_pairs)
  for p in $pairs; do out="${out:+$out }-ffile-prefix-map=$p"; done
  printf '%s\n' "$out"
}

# The x86_64 musl binary is a static PIE: it relocates itself at start, from
# one 24-byte record for each pointer in its data. In the packed form
# (DT_RELR) those records take a hundredth of the space, and no instruction
# changes; the musl startup code Rust links reads both forms. The GNU ld in
# cross's image does not write DT_RELR, so this link uses the lld that ships
# with the Rust toolchain, which gcc finds as `ld.lld` in the directory -B
# names. Every other target keeps its own linker: aarch64 musl is no PIE and
# has no such records, and a gnu binary would need the DT_RELR support of a
# newer glibc.
#
# --icf=all keeps one copy of functions whose machine code is the same. It
# folds functions only, never data. In the symbol file a folded function's
# address carries every one of its names, so a resolved crash report can show
# another of them (docs/troubleshooting.md).
link_flags() {
  case "$1" in
    x86_64-unknown-linux-musl) ;;
    *) return 0 ;;
  esac
  local sysroot host dir
  sysroot=$(rustc --print sysroot) || die "rustc names no sysroot, so its lld cannot be found"
  host=$(rustc -vV | sed -n 's/^host: //p')
  dir="$sysroot/lib/rustlib/$host/bin/gcc-ld"
  [ -x "$dir/ld.lld" ] || die "no $dir/ld.lld: the $1 link needs the lld of the Rust toolchain"
  case "$dir" in
    *[[:space:]]*) die "cannot pass '$dir' to the linker: a path containing whitespace cannot travel in RUSTFLAGS" ;;
  esac
  printf '%s\n' "-C link-arg=-fuse-ld=lld -C link-arg=-B$dir -C link-arg=-Wl,--pack-dyn-relocs=relr -C link-arg=-Wl,--icf=all"
}

cmd_build() {
  [ $# -ge 2 ] && [ $# -le 3 ] || die "usage: $0 build <target-triple> <features> [cargo|cross]"
  local target="$1" features="$2" tool="${3:-cargo}" split remap cmap link
  case "$tool" in cargo|cross) ;; *) die "unknown build tool '$tool' (cargo or cross)" ;; esac
  split=$(bash "$ROOT/scripts/split-debuginfo.sh" --rustflags "$target")
  remap=$(rustflags)
  cmap=$(cflags)
  link=$(link_flags "$target")
  cd "$ROOT"
  # mimalloc's options.c prints __DATE__ and __TIME__, the wall clock of the
  # compile, into the binary. GCC takes both from SOURCE_DATE_EPOCH when it is
  # set, and the commit's own time is the one every rebuild of it agrees on.
  # A value already in the environment is kept, as the convention asks.
  if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$ROOT" log -1 --format=%ct HEAD 2>/dev/null) \
      || die "$ROOT is not a git checkout, so there is no commit time for SOURCE_DATE_EPOCH (and no commit for sipnab --version). Build from a checkout, or set SOURCE_DATE_EPOCH."
  fi
  export SOURCE_DATE_EPOCH
  # APPENDED to RUSTFLAGS, never replacing it: ci.yml sets -Dwarnings
  # workflow-wide, and a set RUSTFLAGS replaces build.rustflags entirely.
  export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$split $remap${link:+ $link}"
  export CFLAGS="${CFLAGS:+$CFLAGS }$cmap"
  # No compiler wrapper. On 2026-11-02 sccache configured as
  # build.rustc-wrapper made two builds of one commit differ in a clock time
  # (run 41514782899): the cc crate routes C compiles through sccache when
  # RUSTC_WRAPPER names it, so mimalloc's __DATE__ and __TIME__ came from the
  # sccache server, which never saw SOURCE_DATE_EPOCH. Set EMPTY, not unset:
  # an empty value overrides a config file's build.rustc-wrapper, and
  # unsetting it does not.
  export RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER= \
    RUSTC_WORKSPACE_WRAPPER= CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=
  if [ "$tool" = cross ]; then
    # cross may not forward RUSTFLAGS into its container, so the split flags
    # also go as --config (see split-debuginfo.sh). The container mounts its
    # own fixed paths, so the remaps there are belt and braces.
    cross build --release --locked \
      --config "$(bash "$ROOT/scripts/split-debuginfo.sh" --cargo-config "$target")" \
      --target "$target" --no-default-features --features "$features" --bin sipnab
  else
    cargo build --release --locked \
      --target "$target" --no-default-features --features "$features" --bin sipnab
  fi
}

cmd_compare() {
  [ $# -eq 2 ] || die "usage: $0 compare <file-a> <file-b>"
  local a="$1" b="$2"
  [ -f "$a" ] || die "no such file: $a"
  [ -f "$b" ] || die "no such file: $b"
  if cmp -s "$a" "$b"; then
    printf 'identical: %s  %s\n' "$(sha256sum "$a" | cut -d' ' -f1)" "$a"
    return 0
  fi
  printf 'NOT reproducible: %s and %s differ\n' "$a" "$b"
  sha256sum "$a" "$b"
  printf 'differing bytes: %s (first ones: offset, octal a, octal b)\n' \
    "$(cmp -l "$a" "$b" | wc -l | tr -d ' ')"
  # Both lists can run to millions of lines, and stopping the writer after the
  # first ones is the point here, so these two pipelines run without pipefail:
  # their status is head's, and the writer's SIGPIPE is not a failure.
  (set +o pipefail; cmp -l "$a" "$b" | head -10)
  printf 'strings that differ (< a, > b):\n'
  (set +o pipefail; diff <(strings -n 6 "$a") <(strings -n 6 "$b") | head -40)
  return 1
}

cmd_copy() {
  [ $# -eq 4 ] || [ $# -eq 5 ] || die "usage: $0 copy <a|b> <target-triple> <features> <workdir> [<rev>]"
  local d="$1" target="$2" features="$3" work="$4" head cargo_home
  case "$d" in a|b) ;; *) die "a copy is a or b, not '$d'" ;; esac
  head=$(git -C "$ROOT" rev-parse --verify "${5:-HEAD}^{commit}")
  mkdir -p "$work"
  work=$(cd "$work" && pwd -P)
  [ ! -e "$work/$d" ] || die "$work/$d exists; give each copy a fresh directory"
  git clone --quiet --no-checkout "$ROOT" "$work/$d"
  git -C "$work/$d" checkout --quiet --detach "$head"
  # Different CARGO_HOMEs, so the registry path varies as well as the
  # checkout's. rustup's toolchains are found through RUSTUP_HOME and stay.
  if [ "$d" = a ]; then cargo_home="${CARGO_HOME:-$HOME/.cargo}"; else cargo_home="$work/cargo-home-b"; fi
  printf '== build %s in %s (CARGO_HOME=%s)\n' "$d" "$work/$d" "$cargo_home"
  CARGO_HOME="$cargo_home" bash "$work/$d/scripts/reproducible-build.sh" build "$target" "$features"
  mkdir -p "$work/$d-dist"
  cp "$work/$d/target/$target/release/sipnab" "$work/$d-dist/sipnab"
  # One stem for both, since the symbol file's name is in .gnu_debuglink.
  (cd "$work/$d-dist" && bash "$work/$d/scripts/split-debuginfo.sh" sipnab sipnab)
}

cmd_check() {
  [ $# -eq 3 ] || [ $# -eq 4 ] || die "usage: $0 check <target-triple> <features> <workdir> [<rev>]"
  local work="$3" d ok=0
  [ ! -e "$work" ] || die "$work exists; give check a fresh directory"
  for d in a b; do cmd_copy "$d" "$@"; done
  cmd_compare "$work/a-dist/sipnab" "$work/b-dist/sipnab" || ok=1
  cmd_compare "$work/a-dist/sipnab.debug" "$work/b-dist/sipnab.debug" || ok=1
  if [ "$ok" -ne 0 ]; then
    printf 'kept %s for inspection\n' "$work" >&2
    return 1
  fi
  rm -rf "$work"
}

main() {
  case "${1:-}" in
    --rustflags) [ $# -eq 1 ] || die "usage: $0 --rustflags"; rustflags ;;
    --link-flags) [ $# -eq 2 ] || die "usage: $0 --link-flags <target-triple>"; link_flags "$2" ;;
    --cflags) [ $# -eq 1 ] || die "usage: $0 --cflags"; cflags ;;
    build) shift; cmd_build "$@" ;;
    check) shift; cmd_check "$@" ;;
    copy) shift; cmd_copy "$@" ;;
    compare) shift; cmd_compare "$@" ;;
    *) die "usage: $0 --rustflags | --cflags | --link-flags <target> | build <target> <features> [cargo|cross] | check <target> <features> <workdir> [<rev>] | copy <a|b> <target> <features> <workdir> [<rev>] | compare <a> <b>" ;;
  esac
}

main "$@"
