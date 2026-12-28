// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The release binary is bit-for-bit reproducible, and these tests hold the
//! pieces that make it so.
//!
//! OpenSSF Silver `build_repeatable` (a MUST at that level): the project must
//! be able to repeat the build of a release from its sources and get exactly
//! the same bytes. Measured on 2026-09-30, two release builds of one commit in
//! two directories were NOT identical: the embedded eBPF object carried the
//! absolute checkout path and the nightly toolchain's `rust-src` path in its
//! BTF, and the linker's build ID hashes the DWARF, where every C object from
//! `ring` and `mimalloc` names the builder's `$CARGO_HOME`. The nightly that
//! compiles the eBPF half was also whatever `nightly` meant on the day, so a
//! rebuild a week later compiled it with a different compiler.
//!
//! `scripts/reproducible-build.sh` is the
//! one rule: `release.yml` builds through it and the scheduled check in
//! `reproducible.yml` builds twice through it and compares. A second copy of
//! the flags anywhere is the drift these tests exist to refuse.
//!
//! The two full builds themselves are the CI job's work (two LTO builds are
//! tens of minutes each), so here the script is driven with a stub `cargo`
//! that records what it was asked to run, and the pure pieces of `build.rs`
//! are called directly through `#[path]`, the way `build_git_triggers_test.rs`
//! drives the git-trigger rule.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "../build_script/bpf_flags.rs"]
mod bpf_flags;
#[path = "support/git.rs"]
mod git;

type TestError = Box<dyn std::error::Error>;

const SCRIPT: &str = "scripts/reproducible-build.sh";

/// The repository root with symlinks resolved.
fn canonical_repo() -> Result<PathBuf, TestError> {
    // Canonical: rustc sees the directory cargo was started in as the kernel
    // reports it, with symlinks resolved, so that is the prefix to remap.
    Ok(Path::new(env!("CARGO_MANIFEST_DIR")).canonicalize()?)
}

fn read(rel: &str) -> Result<String, TestError> {
    Ok(std::fs::read_to_string(canonical_repo()?.join(rel))
        .map_err(|e| format!("read {rel}: {e}"))?)
}

fn text(out: &Output) -> String {
    format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Run the script from the checkout with `CARGO_HOME` set to `cargo_home`.
fn script(args: &[&str], cargo_home: &str) -> Result<Output, TestError> {
    Ok(Command::new("bash")
        .arg(canonical_repo()?.join(SCRIPT))
        .args(args)
        .current_dir(canonical_repo()?)
        .env("CARGO_HOME", cargo_home)
        .output()?)
}

fn stdout(out: &Output) -> String {
    assert!(out.status.success(), "{}", text(out));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The remaps name the two prefixes that vary between builders: where the
/// checkout is, and where cargo keeps its registry sources. The checkout's
/// prefix covers the eBPF crate and the build's own `target/`.
#[test]
fn the_rustflags_remap_the_checkout_and_the_cargo_home() -> Result<(), TestError> {
    let flags = stdout(&script(&["--rustflags"], "/opt/some-cargo-home")?);
    let root = canonical_repo()?.display().to_string();
    for want in [
        format!("--remap-path-prefix={root}=/sipnab"),
        "--remap-path-prefix=/opt/some-cargo-home=/cargo".to_string(),
    ] {
        assert!(
            flags.split_whitespace().any(|f| f == want),
            "--rustflags lacks {want}:\n{flags}"
        );
    }
    Ok(())
}

/// C objects carry the same paths in their DWARF, and rustc's remap does not
/// reach the C compiler. The C flags must map the SAME prefixes to the SAME
/// names: two lists would agree today and drift apart silently.
#[test]
fn the_cflags_map_the_same_prefixes_as_the_rustflags() -> Result<(), TestError> {
    let rust = stdout(&script(&["--rustflags"], "/opt/some-cargo-home")?);
    let c = stdout(&script(&["--cflags"], "/opt/some-cargo-home")?);
    let pairs = |s: &str, prefix: &str| -> Vec<String> {
        s.split_whitespace()
            .filter_map(|f| f.strip_prefix(prefix).map(str::to_string))
            .collect()
    };
    let r = pairs(&rust, "--remap-path-prefix=");
    let m = pairs(&c, "-ffile-prefix-map=");
    assert!(!r.is_empty(), "no remaps at all:\n{rust}");
    assert_eq!(r, m, "the Rust remaps and the C prefix maps disagree");
    Ok(())
}

/// A path with whitespace cannot travel in RUSTFLAGS, which cargo splits on
/// whitespace. Refused by name rather than silently split into two flags.
#[test]
fn a_cargo_home_with_whitespace_is_refused() -> Result<(), TestError> {
    let out = script(&["--rustflags"], "/opt/cargo home")?;
    assert!(
        !out.status.success(),
        "accepted a split path:\n{}",
        text(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("whitespace"),
        "the refusal does not say why:\n{}",
        text(&out)
    );
    Ok(())
}

/// `build` runs the release's cargo command with the split flags AND the
/// remaps appended to an ambient RUSTFLAGS, the C prefix maps in CFLAGS,
/// `--locked`, and the feature set it was given. A stub `cargo` on PATH
/// records the invocation instead of compiling.
#[test]
fn build_runs_the_release_command_with_every_flag() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("cargo.log");
    let stub = dir.path().join("cargo");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\n{{ echo \"ARGS $*\"; echo \"RUSTFLAGS $RUSTFLAGS\"; \
             echo \"CFLAGS $CFLAGS\"; echo \"SDE $SOURCE_DATE_EPOCH\"; }} > '{}'\n",
            log.display()
        ),
    )?;
    let mut perms = std::fs::metadata(&stub)?.permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&stub, perms)?;

    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("bash")
        .arg(canonical_repo()?.join(SCRIPT))
        .args(["build", "x86_64-unknown-linux-gnu", "full,bpf"])
        .current_dir(canonical_repo()?)
        .env("PATH", path)
        .env("CARGO_HOME", "/opt/some-cargo-home")
        .env("RUSTFLAGS", "-Dwarnings")
        .env_remove("SOURCE_DATE_EPOCH")
        .output()?;
    assert!(out.status.success(), "{}", text(&out));
    let rec = std::fs::read_to_string(&log)?;

    let args = rec
        .lines()
        .find_map(|l| l.strip_prefix("ARGS "))
        .unwrap_or("");
    for want in [
        "build",
        "--release",
        "--locked",
        "--target x86_64-unknown-linux-gnu",
        "--no-default-features",
        "--features full,bpf",
        "--bin sipnab",
    ] {
        assert!(args.contains(want), "cargo was not given {want}:\n{rec}");
    }
    let rustflags = rec
        .lines()
        .find_map(|l| l.strip_prefix("RUSTFLAGS "))
        .unwrap_or("");
    assert!(
        rustflags.starts_with("-Dwarnings "),
        "an ambient RUSTFLAGS must be appended to, not replaced:\n{rec}"
    );
    for want in [
        "-C strip=none",
        "--remap-path-prefix=/opt/some-cargo-home=/cargo",
    ] {
        assert!(rustflags.contains(want), "RUSTFLAGS lacks {want}:\n{rec}");
    }
    let cflags = rec
        .lines()
        .find_map(|l| l.strip_prefix("CFLAGS "))
        .unwrap_or("");
    assert!(
        cflags.contains("-ffile-prefix-map=/opt/some-cargo-home=/cargo"),
        "CFLAGS lacks the cargo-home map:\n{rec}"
    );
    // mimalloc's options.c prints `__DATE__` and `__TIME__`, which put the
    // wall-clock time of the build into the binary: the one difference left
    // after the remaps, measured. GCC takes both from SOURCE_DATE_EPOCH when
    // it is set, and the commit's own time is the one every rebuild agrees on.
    let commit_time =
        git::project(canonical_repo()?, &["log", "-1", "--format=%ct", "HEAD"])?.output()?;
    let want = String::from_utf8_lossy(&commit_time.stdout)
        .trim()
        .to_string();
    let sde = rec
        .lines()
        .find_map(|l| l.strip_prefix("SDE "))
        .unwrap_or("");
    assert!(!want.is_empty(), "git gave no commit time");
    assert_eq!(
        sde, want,
        "SOURCE_DATE_EPOCH must be the commit time of the checkout:\n{rec}"
    );
    Ok(())
}

/// The x86_64 musl link packs its relative relocations, 779,360 bytes of the
/// 0.5.301 binary, and folds identical functions. Both need the lld of the
/// Rust toolchain: the GNU ld of cross's image does neither. The other release
/// targets keep their linker.
#[test]
fn only_the_x86_64_musl_link_uses_the_toolchains_lld() -> Result<(), TestError> {
    let flags = stdout(&script(
        &["--link-flags", "x86_64-unknown-linux-musl"],
        "/opt/some-cargo-home",
    )?);
    let args: Vec<&str> = flags
        .split_whitespace()
        .filter_map(|f| f.strip_prefix("link-arg="))
        .collect();
    assert!(
        args.contains(&"-fuse-ld=lld")
            && args.contains(&"-Wl,--pack-dyn-relocs=relr")
            && args.contains(&"-Wl,--icf=all"),
        "{flags}"
    );
    // Two statics may not share an address, so data is never folded.
    assert!(!flags.contains("ignore-data-address-equality"), "{flags}");
    let dir = args
        .iter()
        .find_map(|a| a.strip_prefix("-B"))
        .ok_or_else(|| format!("no -B directory for gcc to find lld in: {flags}"))?;
    assert!(
        Path::new(dir).join("ld.lld").is_file(),
        "the toolchain has no ld.lld in {dir}"
    );
    for target in [
        "aarch64-unknown-linux-musl",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
    ] {
        let other = stdout(&script(&["--link-flags", target], "/opt/some-cargo-home")?);
        assert_eq!(other, "", "{target} must keep its own linker");
    }
    Ok(())
}

/// `compare` is the verdict of the check: identical files pass, and differing
/// ones fail with evidence (where they first differ) rather than a bare no.
#[test]
fn compare_passes_identical_files_and_fails_differing_ones_with_evidence() -> Result<(), TestError>
{
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let c = dir.path().join("c");
    std::fs::write(&a, b"same bytes /sipnab/src/main.rs")?;
    std::fs::write(&b, b"same bytes /sipnab/src/main.rs")?;
    std::fs::write(&c, b"same bytes /home/xx/src/main.rs")?;
    let run = |x: &Path, y: &Path| -> Result<std::process::Output, TestError> {
        Ok(Command::new("bash")
            .arg(canonical_repo()?.join(SCRIPT))
            .arg("compare")
            .arg(x)
            .arg(y)
            .output()?)
    };
    let same = run(&a, &b)?;
    assert!(same.status.success(), "{}", text(&same));
    let diff = run(&a, &c)?;
    assert!(
        !diff.status.success(),
        "differing files passed:\n{}",
        text(&diff)
    );
    let all = text(&diff);
    assert!(
        all.contains("differ") && all.contains("/home/xx"),
        "the failure shows no evidence of what differs:\n{all}"
    );
    Ok(())
}

/// The eBPF object is built by `build.rs` in a nested cargo that sets its own
/// `CARGO_ENCODED_RUSTFLAGS`, so the outer build's flags never reached it.
/// The remaps must: the checkout path lands in the object's BTF.
/// Everything else in the outer flags (`-Dwarnings`, `-C strip=none`) stays
/// out, because it is not what the kernel crate is built with.
#[test]
fn the_bpf_build_takes_the_outer_remaps_and_nothing_else() -> Result<(), TestError> {
    let outer = [
        "-Dwarnings",
        "-C",
        "strip=none",
        "--remap-path-prefix=/work/sipnab=/sipnab",
        "--remap-path-prefix",
        "/home/u/.cargo=/cargo",
    ]
    .join("\x1f");
    let inner = bpf_flags::inner_rustflags("x86_64", &outer, Some("/home/u/.rustup/toolchains/n"));
    let flags: Vec<&str> = inner.split('\x1f').collect();
    for want in [
        "--cfg=bpf_target_arch=\"x86_64\"",
        "-Cdebuginfo=2",
        "-Clink-arg=--btf",
        "--remap-path-prefix=/work/sipnab=/sipnab",
        "--remap-path-prefix=/home/u/.cargo=/cargo",
        "--remap-path-prefix=/home/u/.rustup/toolchains/n=/rustc-sysroot",
    ] {
        assert!(flags.contains(&want), "inner flags lack {want}: {flags:?}");
    }
    for unwanted in ["-Dwarnings", "strip=none", "-C"] {
        assert!(
            !flags.contains(&unwanted),
            "inner flags carry {unwanted} from the outer build: {flags:?}"
        );
    }
    // A contributor build: no outer remaps, no sysroot known. The flags the
    // loader needs are all still there, and nothing empty is emitted.
    let plain = bpf_flags::inner_rustflags("aarch64", "", None);
    assert_eq!(
        plain,
        "--cfg=bpf_target_arch=\"aarch64\"\x1f-Cdebuginfo=2\x1f-Clink-arg=--btf"
    );
    Ok(())
}

/// The eBPF half is compiled by a nightly. `nightly` alone names a different
/// compiler every day, so a release could not be rebuilt a week later: the
/// channel is a dated nightly, and build.rs reads it from the toolchain file.
#[test]
fn the_bpf_nightly_is_pinned_to_a_date_and_read_from_one_file() -> Result<(), TestError> {
    let toml = read("bpf/rust-toolchain.toml")?;
    let channel = bpf_flags::toolchain_channel(&toml)
        .ok_or_else(|| format!("no channel in bpf/rust-toolchain.toml:\n{toml}"))?;
    let date = channel
        .strip_prefix("nightly-")
        .ok_or_else(|| format!("channel {channel:?} is not a dated nightly"))?;
    assert!(
        date.len() == 10
            && date.chars().enumerate().all(|(i, c)| if i == 4 || i == 7 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }),
        "channel {channel:?} is not nightly-YYYY-MM-DD"
    );
    let build_rs = read("build.rs")?;
    assert!(
        build_rs.contains("toolchain_channel") && !build_rs.contains("\"nightly\","),
        "build.rs must run the channel bpf/rust-toolchain.toml names, not a \
         literal `nightly`"
    );
    let release = read(".github/workflows/release.yml")?;
    assert!(
        !release.contains("rustup toolchain install nightly"),
        "release.yml installs a floating nightly instead of the pinned one"
    );
    Ok(())
}

/// The shape of the channel parser: the `channel` key under `[toolchain]`,
/// comments and other keys ignored.
#[test]
fn the_toolchain_channel_parser_reads_only_the_channel_key() -> Result<(), TestError> {
    let toml = "# nightly is mentioned here\n[toolchain]\ncomponents = [\"rust-src\"]\n\
                channel = \"nightly-2026-08-09\"\n";
    assert_eq!(
        bpf_flags::toolchain_channel(toml).as_deref(),
        Some("nightly-2026-08-09")
    );
    assert_eq!(bpf_flags::toolchain_channel("[toolchain]\n"), None);
    Ok(())
}

/// Release and check build through the same script, so the check proves the
/// build the release performs and not a neighbor of it.
#[test]
fn the_release_and_the_check_build_through_the_same_script() -> Result<(), TestError> {
    let release = read(".github/workflows/release.yml")?;
    for step in ["- name: Build (native)", "- name: Build (cross)"] {
        let at = release
            .find(step)
            .ok_or_else(|| format!("release.yml has no {step:?} step"))?;
        let rest = &release[at + step.len()..];
        let end = rest.find("\n      - ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("bash scripts/reproducible-build.sh build"),
            "{step} does not build through the script:\n{body}"
        );
    }

    let check = read(".github/workflows/reproducible.yml")?;
    assert!(
        check.contains("bash scripts/reproducible-build.sh copy \"$COPY\"")
            && check.contains("copy: [a, b]")
            && check.contains("for f in sipnab sipnab.debug; do")
            && check.contains("bash scripts/reproducible-build.sh compare"),
        "reproducible.yml does not make the script's two copies and compare them"
    );
    // The check builds with `build`, the same entry point release.yml uses:
    // the `build` of the clone's own copy of the script, so a check of an
    // older tag builds the way that tag's release did.
    let script_text = read(SCRIPT)?;
    let function = |name: &str| -> Result<String, TestError> {
        let body = script_text
            .split_once(&format!("\n{name}() {{\n"))
            .ok_or_else(|| format!("the script has no {name}"))?
            .1;
        Ok(body.split("\n}\n").next().unwrap_or(body).to_string())
    };
    let copy = function("cmd_copy")?;
    assert!(
        copy.contains("/scripts/reproducible-build.sh\" build "),
        "cmd_copy does not build through the script's `build`:\n{copy}"
    );
    let check = function("cmd_check")?;
    assert!(
        check.contains("for d in a b; do cmd_copy \"$d\" \"$@\"; done"),
        "cmd_check does not make its two copies through cmd_copy:\n{check}"
    );
    Ok(())
}

/// The check job follows the repository's rules for jobs: bounded, read-only,
/// on a schedule, and on pull requests that touch what the build reads.
#[test]
fn the_check_workflow_is_bounded_read_only_and_triggered_by_build_inputs() -> Result<(), TestError>
{
    let wf = read(".github/workflows/reproducible.yml")?;
    assert!(
        wf.contains("timeout-minutes:"),
        "the check job is unbounded"
    );
    assert!(
        wf.contains("permissions:\n  contents: read"),
        "workflow-level permissions must be read-only"
    );
    assert!(wf.contains("schedule:"), "no scheduled run");
    assert!(wf.contains("pull_request:"), "no pull-request trigger");
    for path in [
        "Cargo.lock",
        "build.rs",
        "build_script/**",
        "bpf/**",
        "scripts/reproducible-build.sh",
        "scripts/split-debuginfo.sh",
        ".github/workflows/reproducible.yml",
    ] {
        assert!(
            wf.contains(&format!("'{path}'")),
            "a change to {path} does not run the check"
        );
    }
    Ok(())
}

/// The check builds with the bpf-linker version the release does. The two
/// workflows fetch archives of different architectures, so each pins its own.
#[test]
fn the_check_and_the_release_pin_one_bpf_linker_version() -> Result<(), TestError> {
    let release = read(".github/workflows/release.yml")?;
    let version = release
        .lines()
        .find_map(|l| l.trim().strip_prefix("BPF_LINKER_VERSION: '"))
        .and_then(|v| v.strip_suffix('\''))
        .ok_or("release.yml sets no BPF_LINKER_VERSION")?;
    let check = read(".github/workflows/reproducible.yml")?;
    assert!(
        check.contains(&format!("\n          version: {version}\n"))
            && check.contains(&format!("/bpf-linker/releases/download/v{version}/")),
        "reproducible.yml does not fetch bpf-linker {version}, the version release.yml pins"
    );
    Ok(())
}

/// Inside a container job the checkout belongs to the runner's user, not the
/// container's root, so git refuses the repository ("dubious ownership") and
/// `reproducible-build.sh` finds no commit time for `SOURCE_DATE_EPOCH`. Every
/// Linux gnu release build failed exactly that way in a build-only Release run
/// (36789365791) before this step existed; the musl and macOS builds, which run
/// on the host, passed. The step must mark the workspace safe, in the build
/// job, before either build step runs.
#[test]
fn container_builds_mark_the_checkout_safe_before_building() -> Result<(), TestError> {
    let wf = read(".github/workflows/release.yml")?;
    let job = &wf[wf.find("\n  build:").ok_or("release.yml has a build job")?..];
    let job = &job[..job.find("\n  release:").unwrap_or(job.len())];
    let safe = job
        .find("safe.directory")
        .ok_or("the build job marks the checkout as a git safe.directory")?;
    for step in ["- name: Build (cross)", "- name: Build (native)"] {
        let at = job.find(step).ok_or_else(|| format!("no `{step}` step"))?;
        assert!(
            safe < at,
            "safe.directory must be set before `{step}`, or the container \
             build cannot read the commit time"
        );
    }
    assert!(
        job.contains("\"$GITHUB_WORKSPACE\"") || job.contains("${{ github.workspace }}"),
        "mark the actual workspace safe, not `*`"
    );
    Ok(())
}

/// The compiler wrappers `build` switches off: rustc's two, under both names
/// cargo reads them by.
const WRAPPER_VARS: [&str; 4] = [
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
];

/// `build` runs cargo with every compiler wrapper switched off: each variable
/// set, and set to the empty string.
///
/// On 2026-11-02 sccache configured as `build.rustc-wrapper` made the two
/// builds of one commit differ in a clock time (run 41514782899). The `cc`
/// crate routes C compiles through sccache when `RUSTC_WRAPPER` names it, so
/// mimalloc's `__DATE__` and `__TIME__` came from the sccache server, which
/// never saw `SOURCE_DATE_EPOCH`. Empty, not unset: an empty value overrides
/// the config file's `build.rustc-wrapper`, and unsetting it does not.
#[test]
fn build_switches_every_compiler_wrapper_off() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("cargo.log");
    let stub = dir.path().join("cargo");
    let mut body = String::from("#!/bin/sh\n{\n");
    for var in WRAPPER_VARS {
        body.push_str(&format!(
            "  if [ \"${{{var}+set}}\" = set ]; then echo \"{var}=[${var}]\"; else echo \"{var} unset\"; fi\n"
        ));
    }
    body.push_str(&format!("}} > '{}'\n", log.display()));
    std::fs::write(&stub, body)?;
    let mut perms = std::fs::metadata(&stub)?.permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&stub, perms)?;

    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut cmd = Command::new("bash");
    cmd.arg(canonical_repo()?.join(SCRIPT))
        .args(["build", "x86_64-unknown-linux-gnu", "full"])
        .current_dir(canonical_repo()?)
        .env("PATH", path)
        .env("CARGO_HOME", "/opt/some-cargo-home");
    for var in WRAPPER_VARS {
        cmd.env(var, "/usr/local/bin/sccache");
    }
    let out = cmd.output()?;
    assert!(out.status.success(), "{}", text(&out));
    let rec = std::fs::read_to_string(&log)?;
    for var in WRAPPER_VARS {
        assert!(
            rec.lines().any(|l| l == format!("{var}=[]")),
            "cargo must run with {var} set and empty, which switches off a \
             wrapper the config file names; it saw:\n{rec}"
        );
    }
    Ok(())
}

/// The mechanism `build` relies on, with real cargo: a wrapper named in the
/// config file runs, and an empty `RUSTC_WRAPPER` stops it.
///
/// The control half matters: without it, a wrapper that never ran for another
/// reason would pass the second half.
#[test]
fn an_empty_rustc_wrapper_overrides_the_config_files_wrapper() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let krate = dir.path().join("probe");
    std::fs::create_dir_all(krate.join("src"))?;
    std::fs::create_dir_all(krate.join(".cargo"))?;
    std::fs::write(
        krate.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )?;
    std::fs::write(krate.join("src/main.rs"), "fn main() {}\n")?;
    let marker = dir.path().join("wrapper-ran");
    let wrapper = dir.path().join("wrapper.sh");
    std::fs::write(
        &wrapper,
        format!("#!/bin/sh\ntouch '{}'\nexec \"$@\"\n", marker.display()),
    )?;
    let mut perms = std::fs::metadata(&wrapper)?.permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&wrapper, perms)?;
    std::fs::write(
        krate.join(".cargo/config.toml"),
        format!("[build]\nrustc-wrapper = \"{}\"\n", wrapper.display()),
    )?;

    let cargo = |empty_wrapper: bool, target: &str| -> Result<Output, TestError> {
        let mut cmd = Command::new(env!("CARGO"));
        cmd.args(["build", "--quiet", "--offline", "--target-dir", target])
            .current_dir(&krate);
        for var in WRAPPER_VARS {
            cmd.env_remove(var);
        }
        if empty_wrapper {
            cmd.env("RUSTC_WRAPPER", "");
        }
        Ok(cmd.output()?)
    };

    let control = cargo(false, "t-control")?;
    assert!(control.status.success(), "{}", text(&control));
    assert!(
        marker.exists(),
        "control: the config file's wrapper did not run, so the second half \
         would prove nothing"
    );
    std::fs::remove_file(&marker)?;

    let off = cargo(true, "t-off")?;
    assert!(off.status.success(), "{}", text(&off));
    assert!(
        !marker.exists(),
        "an empty RUSTC_WRAPPER must stop the config file's wrapper"
    );
    Ok(())
}
