// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! UX contracts of the top-level CLI surface: --help must group its ~140
//! flags under section headings (one flat Options: list is unscannable),
//! and --completions must emit a usable shell completion script.
#![cfg(feature = "native")]

type TestError = Box<dyn std::error::Error>;

#[path = "support/run.rs"]
mod run_support;

#[path = "support/source_scan.rs"]
mod source_scan;

/// Runs the `sipnab` binary from the crate root under the shared test baseline
/// (see [`run_support::run`]); this surface asserts only on stdout and exit
/// codes, so it leaves `SIPNAB_LOG` unset (`None`).
///
/// # Arguments
/// * `args` — CLI arguments to pass.
///
/// # Returns
/// `(stdout, stderr, exit_code)` of the finished process.
fn run(args: &[&str]) -> Result<(String, String, Option<i32>), TestError> {
    Ok(run_support::run(args, None)?)
}

/// --help must render section headings, not one flat Options: wall.
#[test]
fn help_groups_flags_under_headings() -> Result<(), TestError> {
    let (stdout, _, code) = run(&["--help"])?;
    assert_eq!(code, Some(0));
    for heading in [
        "Capture:",
        "Mode:",
        "Matching:",
        "Output:",
        "Security:",
        "TLS / Decryption:",
        "Config:",
    ] {
        assert!(
            stdout.contains(heading),
            "--help must contain the '{heading}' section heading:\n{stdout}"
        );
    }
    Ok(())
}

/// --completions <shell> prints a completion script to stdout and exits 0.
#[test]
fn completions_emit_scripts_for_each_shell() -> Result<(), TestError> {
    for shell in ["bash", "zsh", "fish"] {
        let (stdout, stderr, code) = run(&["--completions", shell])?;
        assert_eq!(code, Some(0), "--completions {shell} failed:\n{stderr}");
        assert!(
            stdout.contains("sipnab"),
            "{shell} completion script must reference the binary:\n{stdout}"
        );
        assert!(
            stdout.len() > 200,
            "{shell} completion script suspiciously short ({} bytes)",
            stdout.len()
        );
    }
    Ok(())
}

/// `sipnab completions SHELL` is `--completions SHELL` in the form most tools
/// have, and refuses the same way.
#[test]
fn completions_as_a_command_print_the_same_script() -> Result<(), TestError> {
    let (flag, _, _) = run(&["--completions", "bash"])?;
    let (command, stderr, code) = run(&["completions", "bash"])?;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(command, flag, "one script for both forms");
    let (stdout, stderr, code) = run(&["completions", "tcsh"])?;
    assert_eq!((stdout.as_str(), code), ("", Some(2)), "{stderr}");
    assert!(stderr.contains("[possible values: bash,"), "{stderr}");
    Ok(())
}

/// A first look at `-h` shows what to type: six common uses before the first
/// of the options, within one screen.
#[test]
fn help_begins_with_common_uses() -> Result<(), TestError> {
    for help in ["-h", "--help"] {
        let (stdout, _, code) = run(&[help])?;
        assert_eq!(code, Some(0), "{help}");
        let screen: Vec<&str> = stdout.lines().take(25).collect();
        let at = screen
            .iter()
            .position(|l| *l == "Common uses:")
            .ok_or("the first screen has no common uses")?;
        let uses = screen[at + 1..]
            .iter()
            .take_while(|l| !l.is_empty())
            .filter(|l| l.contains(" sipnab "))
            .count();
        assert_eq!(uses, 6, "{help}: {screen:?}");
    }
    Ok(())
}

/// An unknown shell name is a usage error (exit 2), not a silent success.
#[test]
fn completions_reject_unknown_shell() -> Result<(), TestError> {
    let (_, stderr, code) = run(&["--completions", "tcsh"])?;
    assert_eq!(code, Some(2), "unknown shell must be a usage error");
    assert!(
        stderr.contains("--completions") && stderr.contains("[possible values: bash,"),
        "the error names the option and the shells it takes:\n{stderr}"
    );
    Ok(())
}

/// `--stir-shaken` must not claim to validate anything it does not.
///
/// It used to read "Validate STIR/SHAKEN identity headers." sipnab decodes the
/// RFC 8224 PASSporT and reports the attestation the originator asserted; it
/// never fetches the referenced certificate and never checks a signature, so a
/// forged Identity header reports exactly like a genuine one. An operator
/// running this on fraud traffic and reading "Validate" would conclude the
/// opposite of the truth — the worst shape a security flag's help can take.
///
/// Both help surfaces are checked, because clap renders two: `-h` prints only
/// the summary line, `--help` prints the full doc comment.
///
/// The block has to be extracted rather than grepped for. clap puts the flag on
/// its own line and the description on the following lines, so the obvious
/// `lines().find(|l| l.contains("--stir-shaken"))` returns "      --stir-shaken"
/// — a line that can never contain "validate", making the assertion dead. It
/// was written that way first, and passed against the unfixed help text.
#[test]
fn stir_shaken_help_does_not_promise_verification_it_never_performs() -> Result<(), TestError> {
    /// The flag's entry: its line plus every indented continuation line, up to
    /// the next flag.
    fn block(help: &str, flag: &str) -> String {
        let mut out = Vec::new();
        let mut in_block = false;
        for line in help.lines() {
            let is_flag_line = line.trim_start().starts_with("--")
                || line.trim_start().starts_with('-') && line.trim_start().len() > 1;
            if line.trim_start().starts_with(flag) {
                in_block = true;
                out.push(line);
                continue;
            }
            if in_block {
                if is_flag_line && !line.trim_start().starts_with(flag) {
                    break;
                }
                out.push(line);
            }
        }
        assert!(!out.is_empty(), "{flag} missing from help:\n{help}");
        out.join("\n")
    }

    for args in [vec!["-h"], vec!["--help"]] {
        let (stdout, _, code) = run(&args)?;
        assert_eq!(code, Some(0), "{args:?} must succeed");
        let entry = block(&stdout, "--stir-shaken");
        assert!(
            !entry.to_lowercase().contains("validate"),
            "`sipnab {}` claims --stir-shaken validates, which it never does:\n{entry}",
            args.join(" ")
        );
        // Not merely avoiding the word: silence would still leave a reader
        // assuming a security flag verifies what it reports.
        assert!(
            entry.contains("no signature verification")
                || entry.contains("does NOT verify the signature"),
            "`sipnab {}` must state plainly that no signature is verified, or \
             an operator reads an unverified claim as a checked one:\n{entry}",
            args.join(" ")
        );
    }
    Ok(())
}

/// The HTTPS listeners' certificate help names the versions each TLS profile
/// serves: TLS 1.2 and 1.3 under `hybrid`, TLS 1.3 alone under `cnsa2`
/// (`served_versions` in src/tls_files.rs). It said "TLS 1.2 and 1.3" with no
/// profile, which is false under `--tls-profile cnsa2`.
///
/// An entry is the flag's line and every line indented deeper than it, so a
/// wrapped description line that starts with another flag's name stays in it.
/// Its text is compared with the whitespace collapsed, since clap wraps the
/// help to the terminal width.
#[cfg(all(feature = "api", feature = "metrics", feature = "mcp-http"))]
#[test]
fn https_listener_cert_help_names_tls13_alone_under_cnsa2() -> Result<(), TestError> {
    fn indent(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }
    let (stdout, _, code) = run(&["--help"])?;
    assert_eq!(code, Some(0), "--help must succeed");
    for flag in ["--metrics-tls-cert", "--api-tls-cert", "--mcp-tls-cert"] {
        let mut rest = stdout
            .lines()
            .skip_while(|l| !l.trim_start().starts_with(&format!("{flag} ")));
        let first = rest
            .next()
            .ok_or_else(|| format!("{flag} missing from --help:\n{stdout}"))?;
        let own = indent(first);
        let entry = std::iter::once(first)
            .chain(rest.take_while(|l| l.trim().is_empty() || indent(l) > own))
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            entry.contains("TLS 1.2 and 1.3 (TLS 1.3 alone under `--tls-profile cnsa2`)"),
            "{flag} help must name TLS 1.3 alone under cnsa2:\n{entry}"
        );
    }
    Ok(())
}

/// The other half of the same contract, and the one that makes it durable.
///
/// `VerificationStatus` has exactly two variants, `NotChecked` and `Expired`,
/// and both are reachable. There is deliberately no `Valid`: sipnab fetches no
/// certificate, so no code path could produce one. That is fine while the help
/// says no signature is checked. It stops being fine the moment someone
/// implements verification, because the natural change (add and construct
/// `Valid`) leaves the CLI help and docs describing the old behavior, which is
/// how the original defect was born.
///
/// So this fails on the FIRST construction of `Valid`, and says what else to
/// update. It is a coupling gate, not a ban on implementing verification.
///
/// Note the gate is a source scan, not a type check — it stays meaningful
/// whether `Valid` is re-added as a variant or spelled some other way, because
/// what it watches for is production code *naming* it.
#[test]
fn implementing_signature_verification_must_also_update_the_claims() -> Result<(), TestError> {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/sip/stir_shaken.rs"
    ))?;

    // Production code only. What makes the help wrong is shipped behavior,
    // not scaffolding: a test may name `Valid` to assert it is absent, or to
    // exercise a decoder, without sipnab verifying anything.
    //
    // Cut at the test MODULE, via the shared rule. This gate used to split the
    // raw text on `#[cfg(test)]`, which stops at the first line that merely
    // SPELLS the attribute — a comment, or the test-only `use` imports other
    // files in this crate put near the top. `stir_shaken.rs` happens to have
    // neither today, so the scan was reading all 255 of its production lines;
    // it was one comment away from reading none of them and still passing.
    let prod = source_scan::production_source(&src);

    assert!(
        !prod.contains("VerificationStatus::Valid"),
        "src/sip/stir_shaken.rs now constructs VerificationStatus::Valid, so \
         sipnab verifies signatures. That is welcome — but the claims that \
         were written for the non-verifying behavior must move with it:\n\
         \x20 - src/cli.rs, the --stir-shaken help (says it does NOT verify)\n\
         \x20 - docs/cli-reference.md, the flag table row and the audit example\n\
         \x20 - docs/api-routes-calls.md, which states the status is only NotChecked \
         or Expired\n\
         \x20 - src/sip/stir_shaken.rs's own module doc\n\
         Update those, then relax this gate."
    );
    Ok(())
}
