// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Build script: embeds git/version metadata for `sipnab --version`.

use std::path::PathBuf;
use std::process::Command;

#[path = "build_script/git_triggers.rs"]
mod git_triggers;

#[cfg(all(feature = "bpf", target_os = "linux"))]
#[path = "build_script/bpf_flags.rs"]
mod bpf_flags;

fn main() {
    let commit = git(&["rev-parse", "--short=8", "HEAD"]).unwrap_or_default();
    let tag = git(&["describe", "--tags", "--exact-match", "HEAD"]).unwrap_or_default();

    // Re-run when this checkout's commit or the tag on it changes, and not
    // when another worktree's refs do: see `git_triggers::rerun_paths`.
    emit_git_rerun_triggers(Some(tag.as_str()).filter(|t| !t.is_empty()));

    // `sipnab_tsan` is set by `.github/workflows/sanitizers.yml` (and by any
    // local ThreadSanitizer build) to swap mimalloc for the system allocator --
    // see the comment on the `#[global_allocator]` in src/main.rs. Declaring it
    // here is what keeps `unexpected_cfgs` quiet on every ordinary build, so a
    // typo in the flag name stays a lint error instead of silently never
    // matching.
    println!("cargo::rustc-check-cfg=cfg(sipnab_tsan)");

    // `kani` is set by the Kani model checker (`cargo kani`), and by nothing
    // else: the proof harnesses sit behind `#[cfg(kani)]`, so no ordinary
    // build, test run, lint or coverage run compiles them. Declared for the
    // same reason as `sipnab_tsan`. See "Kani proofs" in
    // docs/internals/testing.md.
    println!("cargo::rustc-check-cfg=cfg(kani)");

    // The eBPF capture backend's kernel half. Behind the feature so that a
    // stock `cargo build` never reaches it: it needs a nightly toolchain and
    // `bpf-linker`, and this crate pins stable 1.97.1.
    build_bpf();

    // "-dirty" reflects only TRACKED modifications. `--untracked-files=no` keeps
    // untracked scratch paths (e.g. the `harness/` integration harness or the
    // Zola-generated `website/public/`) from marking an otherwise-clean build
    // dirty; only edits to checked-in files count.
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"])
        .map(|s| if s.is_empty() { "" } else { "-dirty" })
        .unwrap_or("");

    println!("cargo:rustc-env=SIPNAB_GIT_COMMIT={commit}");
    println!("cargo:rustc-env=SIPNAB_GIT_TAG={tag}");
    println!("cargo:rustc-env=SIPNAB_GIT_DIRTY={dirty}");

    // The target triple, for the crash report: it names which published
    // symbol file (`sipnab-<version>-<target>.debug`) matches this binary.
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=SIPNAB_TARGET={target}");

    // A GNU build ID in every Linux binary. It is what pairs a stripped
    // release binary, and the crash report it writes, with the symbol file
    // `scripts/split-debuginfo.sh` publishes beside it. Debian's gcc adds one
    // by default, but that is the toolchain's choice rather than this
    // project's, and a cross toolchain configured otherwise would ship
    // binaries nothing can be matched to. The split refuses such a binary, so
    // the omission would surface only at release time; asking for the ID here
    // means it never arises.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo:rustc-link-arg-bins=-Wl,--build-id");
    }

    // The `audio` feature no longer links libasound into the binary: device
    // output lives in the `sipnab-audio` cdylib plugin, which the binary
    // dlopen's lazily. The binary thus starts fine without libasound — only
    // live playback needs it — so no build-time runtime-dependency warning is
    // required for the `audio` feature anymore.
}

/// Emit `cargo:rerun-if-changed` lines so a new commit in this checkout, or a
/// change to the tag on it, forces the build script to re-run and re-capture
/// the commit hash and tag. `head_tag` is what `git describe --exact-match`
/// printed.
fn emit_git_rerun_triggers(head_tag: Option<&str>) {
    let checkout = std::env::var_os("CARGO_MANIFEST_DIR").map_or_else(|| ".".into(), PathBuf::from);
    for path in git_triggers::rerun_paths(&checkout, head_tag) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

/// Run `git` with the given arguments and return trimmed stdout.
///
/// Returns `None` when git is unavailable, exits non-zero, or emits
/// non-UTF-8 output, so the build falls back to placeholder values.
fn git(args: &[&str]) -> Option<String> {
    Command::new("git")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Build `bpf/` for `bpfel-unknown-none` and put the object where the loader's
/// `include_bytes!` can find it.
///
/// **A separate package, on purpose.** `bpf/` carries its own empty
/// `[workspace]` table and sits in the root manifest's `exclude` list, so a
/// host build never resolves its dependencies or its nightly toolchain file.
/// Pulling it into the workspace would make a stock `cargo build` demand a
/// toolchain most contributors do not have.
#[cfg(all(feature = "bpf", target_os = "linux"))]
fn build_bpf() {
    use std::process::Stdio;

    println!("cargo:rerun-if-changed=bpf/src");
    println!("cargo:rerun-if-changed=bpf/Cargo.toml");
    println!("cargo:rerun-if-changed=bpf/Cargo.lock");
    println!("cargo:rerun-if-changed=bpf/rust-toolchain.toml");
    println!("cargo:rerun-if-changed=crates/sipnab-bpf-types/src");

    let out_dir = std::path::PathBuf::from(
        std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR for build scripts"),
    );
    // Its own target directory: cargo takes a lock per target dir, and the
    // inner build runs while the outer one holds ours.
    let target_dir = out_dir.join("bpf-target");

    // `bpfel` on a little-endian host, `bpfeb` on a big-endian one. Derived
    // rather than assumed, because the BPF object's byte order has to match the
    // machine that will load it.
    let endian = std::env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let prefix = match endian.as_str() {
        "big" => "bpfeb",
        "little" => "bpfel",
        other => panic!("cannot build BPF for an unknown target endianness: {other:?}"),
    };
    let bpf_target = format!("{prefix}-unknown-none");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    // `--manifest-path`, NOT `--package`. The kernel crate is deliberately
    // excluded from this workspace, so cargo cannot resolve it by name from
    // here — `aya-build` builds that way and fails with a package-not-found
    // that says nothing about the cause.
    // ONE rule, TWO explicitly chosen modes.
    //
    // Default (`SIPNAB_BPF_REQUIRED` unset): a prerequisite this machine does
    // not have degrades. `--all-features` is the pre-push clippy gate, the
    // rustdoc gate and every contributor's habit, and it sweeps up every
    // feature including this one; exploding here would mean a contributor
    // without nightly or bpf-linker cannot build sipnab at all.
    //
    // `SIPNAB_BPF_REQUIRED=1`: the same prerequisites are hard errors. Set by
    // `.github/workflows/release.yml` on the targets that ship `bpf`. The
    // degrading path embeds an EMPTY placeholder object, so the binary
    // advertises `bpf` in `--version` and refuses at runtime on every host it
    // reaches -- the right trade for one contributor's laptop and exactly the
    // wrong one for an artefact thousands of people install.
    //
    // This used to be one-sided: a missing bpf-linker warned, a missing nightly
    // panicked. Which prerequisite is absent is not a property anyone chose,
    // and it is the wrong thing for the strictness to depend on.
    println!("cargo:rerun-if-env-changed=SIPNAB_BPF_REQUIRED");
    let required = std::env::var("SIPNAB_BPF_REQUIRED").is_ok_and(|v| v == "1");

    // Degrade, or refuse, depending on the mode. Never a silent no-op: the
    // placeholder is empty and the loader checks for it and refuses by name.
    let degrade_or_die = |reason: &str| {
        assert!(
            !required,
            "SIPNAB_BPF_REQUIRED=1 and the eBPF kernel programs cannot be built: \
             {reason}. A published binary must not advertise `bpf` in --version \
             and then refuse at runtime. Install the nightly toolchain \
             bpf/rust-toolchain.toml pins (`cd bpf && rustup toolchain install`) \
             and bpf-linker, matched to the \
             LLVM installed on this host (0.9.13 pairs with LLVM 19; 0.11 wants \
             LLVM 23.1)."
        );
        println!(
            "cargo:warning={reason}, so the `bpf` feature is compiled WITHOUT its \
             kernel programs. sipnab builds and every other backend works; \
             --uprobe-backend bpf will refuse at runtime rather than capture \
             nothing. Install the nightly bpf/rust-toolchain.toml pins \
             (`cd bpf && rustup toolchain install`) and bpf-linker (0.9.13 pairs \
             with LLVM 19; 0.11 wants LLVM 23.1), or set SIPNAB_BPF_REQUIRED=1 to \
             turn this into a build failure."
        );
        std::fs::write(out_dir.join("sipnab-bpf"), b"")
            .expect("could not write the placeholder BPF object");
    };

    let have_linker = Command::new("bpf-linker")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !have_linker {
        degrade_or_die("bpf-linker not found");
        return;
    }

    // The dated nightly `bpf/rust-toolchain.toml` names, never a bare
    // `nightly`: the object is embedded in the binary, so the compiler that
    // builds it is part of what a reproducible release pins.
    let Some(channel) = std::fs::read_to_string("bpf/rust-toolchain.toml")
        .ok()
        .and_then(|t| bpf_flags::toolchain_channel(&t))
    else {
        degrade_or_die("bpf/rust-toolchain.toml is missing or names no [toolchain] channel");
        return;
    };
    // Where that nightly's `rust-src` lives, so its paths can be remapped out
    // of the object. `None` when the toolchain is absent, which the build
    // below then reports through the same degrade-or-die rule.
    let sysroot = Command::new("rustup")
        .args(["run", &channel, "rustc", "--print", "sysroot"])
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let outer_flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();

    let spawned = Command::new("rustup")
        .args([
            "run",
            &channel,
            "cargo",
            "build",
            "--manifest-path",
            "bpf/Cargo.toml",
            "--locked",
            "-Z",
            "build-std=core",
            "--bins",
            "--release",
            "--target",
            &bpf_target,
        ])
        .arg("--target-dir")
        .arg(&target_dir)
        // The loader's BTF flags, plus the outer build's path remaps: see
        // `build_script/bpf_flags.rs`.
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            bpf_flags::inner_rustflags(&arch, &outer_flags, sysroot.as_deref()),
        )
        // The outer build's wrappers point at the stable toolchain; the inner
        // one must use nightly's own.
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    // Two distinguishable outcomes, both routed through the SAME rule:
    // `rustup` is absent (or nightly is not installed, which it reports as a
    // non-zero exit), and the kernel crate failed to compile. Neither can
    // produce an object, and a build that cannot produce one must not pretend
    // it did.
    match spawned {
        Err(e) => {
            degrade_or_die(&format!("could not run `rustup` to select nightly ({e})"));
            return;
        }
        Ok(status) if !status.success() => {
            degrade_or_die(
                "the nightly build of the eBPF programs failed (missing nightly \
                 toolchain, missing rust-src, or a bpf-linker that does not match \
                 this host's LLVM)",
            );
            return;
        }
        Ok(_) => {}
    }

    let built = target_dir
        .join(&bpf_target)
        .join("release")
        .join("sipnab-bpf");
    let dest = out_dir.join("sipnab-bpf");
    std::fs::copy(&built, &dest).unwrap_or_else(|e| {
        panic!(
            "the eBPF build reported success but produced no object at {}: {e}",
            built.display()
        )
    });
}

/// Without the feature — or off Linux, where the programs could never load —
/// there is nothing to build and nothing to require.
#[cfg(not(all(feature = "bpf", target_os = "linux")))]
fn build_bpf() {}
