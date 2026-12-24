// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which source files may name a cryptographic crate.
//!
//! What protects sipnab's own data runs on one library, called from
//! `src/crypto/`, the TLS provider, the fleet's sealed files in
//! `sipnab-common`, and `sipnab cert create` through rcgen. What reads
//! captured traffic protects nothing and may use algorithms no standard
//! approves; it is in `src/analysis_crypto.rs`. A crate named anywhere else
//! puts protection outside the one library, or mixes the two sides, and
//! nothing else in the build would say so.
#![cfg(feature = "native")]

#[path = "support/repo.rs"]
mod repo;
#[path = "support/source_scan.rs"]
mod source_scan;

use repo::repo;

type TestError = Box<dyn std::error::Error>;

/// The files that protect, or make the TLS provider.
const PROTECTING: &[&str] = &[
    "src/crypto/",
    "src/tls_files.rs",
    "src/tls_files/cnsa2.rs",
    "crates/sipnab-common/src/seal.rs",
];
/// The file that makes keys and certificates, with rcgen.
const CERTIFYING: &[&str] = &["src/app/cert.rs"];
/// The files that only read captured traffic.
const ANALYZING: &[&str] = &["src/analysis_crypto.rs", "src/analysis_crypto/"];
/// The files that may call the analysis side: the decoders of captured
/// traffic, and the two run modes that hand them their backend.
/// `src/secret_files.rs` does in a test, of the RSA key loader.
const READING_CAPTURES: &[&str] = &[
    "src/analysis_crypto",
    "src/capture/",
    "src/rtp/srtp.rs",
    "src/app/batch.rs",
    "src/app/tui_mode.rs",
    "src/secret_files.rs",
];

/// The library of the protecting side.
const LIBRARY: &[&str] = &["aws_lc_rs", "openssl"];
/// Crates only the analysis side may use.
const ANALYSIS_ONLY: &[&str] = &["aes", "cbc", "rsa"];

/// Every production line of `src/` that uses the crate `name`, as
/// `(file, line number, line)`.
fn uses(sources: &[(String, String)], name: &str) -> Vec<(String, usize, String)> {
    let mut found = Vec::new();
    for (file, code) in sources {
        for (at, line) in code.lines().enumerate() {
            if names_crate(line, name) {
                found.push((file.clone(), at + 1, line.trim().to_owned()));
            }
        }
    }
    found
}

/// Whether `line` has a path that starts with the crate `name`, or rustls's
/// module of that name.
fn names_crate(line: &str, name: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(name).any(|(at, _)| {
        let (before, after) = (&line[..at], &line[at + name.len()..]);
        let path = after.starts_with("::") || (after.starts_with(';') && before.contains("use "));
        let start = !before.ends_with(ident) && !before.ends_with("::");
        path && (start || before.ends_with("rustls::crypto::"))
    })
}

/// The production code of each file under `src/` and of `sipnab-common`, comments and strings
/// blanked.
fn sources() -> Result<Vec<(String, String)>, TestError> {
    let mut out = Vec::new();
    let mut dirs = vec![repo().join("src"), repo().join("crates/sipnab-common/src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            let rel = path
                .strip_prefix(repo())?
                .to_string_lossy()
                .replace('\\', "/");
            if path.is_dir() {
                dirs.push(path);
            } else if rel.ends_with(".rs") && !rel.contains("test") {
                let text = std::fs::read_to_string(&path)?;
                out.push((
                    rel,
                    source_scan::code_only(source_scan::production_source(&text)),
                ));
            }
        }
    }
    Ok(out)
}

/// The uses in files `allowed` does not list.
fn outside(uses: Vec<(String, usize, String)>, allowed: &[&[&str]]) -> Vec<String> {
    uses.into_iter()
        .filter(|(file, _, _)| {
            !allowed
                .iter()
                .flat_map(|set| set.iter())
                .any(|a| file == a || (!a.ends_with(".rs") && file.starts_with(a)))
        })
        .map(|(file, at, line)| format!("{file}:{at}: {line}"))
        .collect()
}

#[test]
fn only_the_crypto_modules_name_a_cryptographic_crate() -> Result<(), TestError> {
    let sources = sources()?;
    assert!(sources.len() > 100, "read only {} files", sources.len());
    let mut wrong = Vec::new();
    for name in LIBRARY {
        wrong.extend(outside(uses(&sources, name), &[PROTECTING, ANALYZING]));
    }
    // Test modules use it too, those behind `cfg(all(test, …))` included.
    let shipped: Vec<_> = sources
        .iter()
        .map(|(file, code)| {
            let end = code.find("\n#[cfg(all(test,").unwrap_or(code.len());
            (file.clone(), code[..end].to_owned())
        })
        .collect();
    wrong.extend(outside(uses(&shipped, "rcgen"), &[CERTIFYING]));
    for name in ANALYSIS_ONLY {
        wrong.extend(outside(uses(&sources, name), &[ANALYZING]));
    }
    assert!(
        wrong.is_empty(),
        "protect data through crate::crypto, and read captured traffic through \
         crate::analysis_crypto:\n{}",
        wrong.join("\n")
    );
    // The scan sees what it looks for.
    for (name, file) in [
        ("aws_lc_rs", "src/crypto/aws_lc.rs"),
        ("aws_lc_rs", "crates/sipnab-common/src/seal.rs"),
        ("rcgen", "src/app/cert.rs"),
        ("rsa", "src/analysis_crypto/rsa_key.rs"),
    ] {
        assert!(
            uses(&sources, name).iter().any(|(f, _, _)| f == file),
            "the scan finds {name} in {file}"
        );
    }
    Ok(())
}

/// Nothing that protects may call the analysis side.
#[test]
fn only_the_decoders_of_captured_traffic_use_the_analysis_side() -> Result<(), TestError> {
    let found: Vec<(String, usize, String)> = sources()?
        .iter()
        .flat_map(|(file, code)| {
            code.lines()
                .enumerate()
                .filter(|(_, line)| line.contains("analysis_crypto::"))
                .map(|(at, line)| (file.clone(), at + 1, line.trim().to_owned()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(!found.is_empty(), "the decoders use it");
    let wrong = outside(found, &[READING_CAPTURES]);
    assert!(
        wrong.is_empty(),
        "crate::analysis_crypto protects nothing; use crate::crypto:\n{}",
        wrong.join("\n")
    );
    Ok(())
}

#[test]
fn the_scan_reads_paths_and_not_words() {
    for (line, name, want) in [
        ("    use rsa::pkcs8::DecodePrivateKey;", "rsa", true),
        ("let c = aes::Aes256::new(k);", "aes", true),
        ("use rustls::crypto::aws_lc_rs;", "aws_lc_rs", true),
        (
            "rustls::crypto::aws_lc_rs::default_provider()",
            "aws_lc_rs",
            true,
        ),
        ("let k: aes_key::Key = k;", "aes", false),
        ("crate::crypto::aws_lc::sha256(b)", "aws_lc_rs", false),
        ("analysis::rsa::Key", "rsa", false),
        ("jose::verify_rs256(k, m, s)", "rsa", false),
    ] {
        assert_eq!(names_crate(line, name), want, "{name} in {line:?}");
    }
}
