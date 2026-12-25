// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab cert create`: a certificate and its key, for a first try of an
//! HTTPS listener or for a private network.
//!
//! The command makes an authority, lets it sign one server certificate, and
//! writes the authority's certificate for the clients. The authority's key
//! is never written: it goes when the command ends. So a client that trusts
//! `ca.pem` trusts this one server certificate, and whoever gets hold of
//! `key.pem` can sign nothing with it.
//!
//! It does so twice: once with ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)),
//! and once with ECDSA on P-256 for the clients that have no ML-DSA in TLS.
//! Each file then holds both, the classical one first, because a program that
//! reads one certificate and one key from a file reads the first.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::cli::cert_args::{CertAlgorithm, CertCli, CertCommand, DEFAULT_NAMES};

/// The file in `--dir` that clients trust: the authority's certificate.
const CA_FILE: &str = "ca.pem";

/// The server certificate's file in `--dir`.
const CERT_FILE: &str = "cert.pem";

/// The private key's file in `--dir`.
const SERVER_KEY_FILE: &str = "key.pem";

/// A certificate this command made.
#[derive(Debug)]
struct Created {
    /// The authority's certificate, for the clients.
    ca: PathBuf,
    /// The server certificate's file.
    cert: PathBuf,
    /// The private key's file.
    key: PathBuf,
    /// The names in it.
    names: Vec<String>,
    /// The day it expires, at 00:00 UTC.
    expires: chrono::NaiveDate,
    /// Which certificates are in the files.
    algorithm: CertAlgorithm,
}

/// `sipnab cert ...`, with `args` as its whole command line, the first being
/// the command's own name. Returns the exit code: 2 when nothing was made.
pub fn main(args: impl IntoIterator<Item = std::ffi::OsString>) -> i32 {
    use clap::Parser as _;
    use std::io::Write as _;
    let cli = match CertCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let e = crate::cli::given::without_value(e);
            return crate::output::stdout::clap_exit_code(&e);
        }
    };
    let CertCommand::Create {
        name,
        dir,
        days,
        algorithm,
    } = cli.command;
    let today = chrono::Utc::now().date_naive();
    match create(&name, &dir, days, algorithm, today) {
        Ok(made) => i32::from(!super::batch::write_stdout(&report(&made))),
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "sipnab cert create: {e}");
            2
        }
    }
}

/// What the command prints: the files, the names, the expiry, and how a
/// listener and a client use them.
fn report(made: &Created) -> String {
    let (ca, cert, key) = (made.ca.display(), made.cert.display(), made.key.display());
    let algorithm = match made.algorithm {
        CertAlgorithm::Both => {
            "ML-DSA-65 (post-quantum, FIPS 204), and ECDSA P-256 for clients without ML-DSA"
        }
        CertAlgorithm::MlDsa65 => {
            "ML-DSA-65 (post-quantum, FIPS 204); a client without ML-DSA cannot connect"
        }
        CertAlgorithm::Es256 => "ECDSA P-256 (classical)",
    };
    // The line to serve with goes with the one that trusts: a certificate for
    // another name is for clients that reach another address.
    let local = made.names.iter().find(|name| {
        name.eq_ignore_ascii_case("localhost") || name.parse().is_ok_and(crate::net::is_loopback)
    });
    let host = local
        .or(made.names.first())
        .map_or_else(String::new, |n| bracketed(n));
    let (bind, where_) = if local.is_some() {
        ("127.0.0.1", String::new())
    } else {
        (
            "ADDRESS",
            format!("  (ADDRESS: where clients reach {host}; off loopback the API needs a token)"),
        )
    };
    format!(
        "certificate  {cert}\n\
         private key  {key} (mode 0600; keep it on this machine)\n\
         for clients  {ca}\n\
         algorithm    {algorithm}\n\
         names        {names}\n\
         expires      {expires} 00:00 UTC\n\
         \n\
         serve:  sipnab -N -d any --api {bind}:8443 --api-tls-cert {cert} --api-tls-key {key}{where_}\n\
         trust:  curl --cacert {ca} https://{host}:8443/health\n\
         renew:  delete the three files, run this command again, restart sipnab, and give the \
         clients the new {CA_FILE}\n",
        names = made.names.join(", "),
        expires = made.expires,
    )
}

/// `name` as a URL holds it: an IPv6 address in brackets.
fn bracketed(name: &str) -> String {
    if name.contains(':') {
        format!("[{name}]")
    } else {
        name.to_string()
    }
}

/// Make a certificate for `names` ([`DEFAULT_NAMES`] when empty) that is
/// valid for `days` from `today`, and write it, its key and the authority's
/// certificate into `dir`.
///
/// # Errors
///
/// A name that is neither a host name nor an IP address, a file that exists,
/// or a directory or file that cannot be written. No file is left behind.
fn create(
    names: &[String],
    dir: &Path,
    days: u32,
    algorithm: CertAlgorithm,
    today: chrono::NaiveDate,
) -> Result<Created, String> {
    let mut wanted: Vec<String> = Vec::new();
    for name in names {
        if rustls::pki_types::ServerName::try_from(name.as_str()).is_err() {
            return Err(format!(
                "--name '{name}' is not a host name or an IP address: give what stands between \
                 https:// and the port, such as capture.example.net or 192.0.2.10"
            ));
        }
        if !wanted.contains(name) {
            wanted.push(name.clone());
        }
    }
    if wanted.is_empty() {
        wanted.extend(DEFAULT_NAMES.map(String::from));
    }
    let expires = today
        .checked_add_days(chrono::Days::new(u64::from(days)))
        .ok_or_else(|| format!("--days {days} is past the calendar"))?;
    let (ca, cert, key) = (
        dir.join(CA_FILE),
        dir.join(CERT_FILE),
        dir.join(SERVER_KEY_FILE),
    );
    // Asked first, so a refusal makes no key and touches nothing. The open
    // below refuses an existing file again, for one that appears meanwhile.
    for path in [&cert, &key, &ca] {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(exists(path));
        }
    }
    let keys: &[&'static rcgen::SignatureAlgorithm] = match algorithm {
        CertAlgorithm::Both => &[&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ML_DSA_65],
        CertAlgorithm::MlDsa65 => &[&rcgen::PKCS_ML_DSA_65],
        CertAlgorithm::Es256 => &[&rcgen::PKCS_ECDSA_P256_SHA256],
    };
    // Room for both keys, so that the text never moves and leaves a copy.
    let mut pem = Pem {
        key: Zeroizing::new(String::with_capacity(16 * 1024)),
        ..Pem::default()
    };
    for &key in keys {
        let one = signed(&wanted, key, today, expires)
            .map_err(|e| format!("could not make the certificate: {e}"))?;
        pem.ca.push_str(&one.ca);
        pem.cert.push_str(&one.cert);
        pem.key.push_str(&one.key);
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("--dir '{}': {e}", dir.display()))?;
    // The certificate last: where it is, the other two are.
    let mut written: Vec<&Path> = Vec::new();
    for (path, text, mode) in [
        (&key, pem.key.as_str(), 0o600),
        (&ca, pem.ca.as_str(), 0o644),
        (&cert, pem.cert.as_str(), 0o644),
    ] {
        if let Err(e) = write_new(path, text, mode) {
            for path in written {
                let _ = std::fs::remove_file(path);
            }
            return Err(e);
        }
        written.push(path);
    }
    Ok(Created {
        ca,
        cert,
        key,
        names: wanted,
        expires,
        algorithm,
    })
}

/// The refusal for a file that exists.
fn exists(path: &Path) -> String {
    format!(
        "'{}' exists, and nothing is overwritten: name another --dir, or delete \
         {CERT_FILE}, {SERVER_KEY_FILE} and {CA_FILE} first",
        path.display()
    )
}

/// The three files' contents.
#[derive(Default)]
struct Pem {
    /// The certificate of each authority.
    ca: String,
    /// Each server certificate.
    cert: String,
    /// The private key of each server certificate, wiped when dropped.
    key: Zeroizing<String>,
}

/// An authority, and the certificate for `names` it signs, each with a key
/// for `algorithm`. Both are valid
/// from the day before `today`, so a client whose clock is behind takes them
/// at once.
fn signed(
    names: &[String],
    algorithm: &'static rcgen::SignatureAlgorithm,
    today: chrono::NaiveDate,
    expires: chrono::NaiveDate,
) -> Result<Pem, rcgen::Error> {
    use chrono::Datelike as _;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    // 00:00 UTC of a day. A month and a day of a calendar date are 1 to 12
    // and 1 to 31.
    let midnight = |day: chrono::NaiveDate| {
        rcgen::date_time_ymd(day.year(), day.month() as u8, day.day() as u8)
    };
    let params = |names: &[String], common_name: &str| -> Result<_, rcgen::Error> {
        let mut params = CertificateParams::new(names)?;
        params.not_before = midnight(today.pred_opt().unwrap_or(today));
        params.not_after = midnight(expires);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::OrganizationName, "sipnab cert create");
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        Ok(params)
    };

    // The two authorities of one run have two names, so that a client that
    // looks an issuer up by its name finds one.
    let mut authority = params(
        &[],
        if algorithm == &rcgen::PKCS_ML_DSA_65 {
            "sipnab cert create authority, ML-DSA-65"
        } else {
            "sipnab cert create authority"
        },
    )?;
    authority.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    authority.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let authority =
        rcgen::CertifiedIssuer::self_signed(authority, KeyPair::generate_for(algorithm)?)?;

    let mut server = params(names, names.first().map_or("", String::as_str))?;
    server.is_ca = IsCa::ExplicitNoCa;
    server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // Tells apart the authorities of two runs, which have one name.
    server.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate_for(algorithm)?;
    let cert = server.signed_by(&key, &authority)?;
    Ok(Pem {
        ca: authority.pem(),
        cert: cert.pem(),
        key: Zeroizing::new(key.serialize_pem()),
    })
}

/// Write `text` to `path` as a new file of `mode`.
///
/// # Errors
///
/// The file exists or cannot be written; a file written in part is removed.
fn write_new(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    use std::io::Write as _;
    let mut file =
        crate::new_file::open_for_write(path, crate::new_file::CreateMode::NewOnly, mode).map_err(
            |e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => exists(path),
                _ => format!("'{}': {e}", path.display()),
            },
        )?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(path);
            format!("'{}': {e}", path.display())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// A name that is no host name or address is refused before anything is
    /// written.
    #[test]
    fn a_name_that_no_client_can_connect_to_is_refused() -> Result<(), TestError> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("tls");
        let today = chrono::Utc::now().date_naive();
        for bad in ["https://capture.example.net", "host:8443", "a b", ""] {
            let got = create(&[bad.to_string()], &dir, 1, CertAlgorithm::Both, today);
            assert!(got.is_err_and(|e| e.contains("--name")), "{bad:?}");
            assert!(!dir.exists(), "{bad:?} wrote something");
        }
        Ok(())
    }

    /// The address to serve on and the one to try go together: the loopback
    /// address when the certificate holds a loopback name, else the address
    /// clients reach, which the operator fills in.
    #[test]
    fn the_serve_line_and_the_trust_line_go_together() -> Result<(), TestError> {
        let today = chrono::Utc::now().date_naive();
        for (names, bind, host) in [
            (&[][..], "127.0.0.1", "localhost"),
            (&["capture.example.net", "::1"], "127.0.0.1", "[::1]"),
            (&["capture.example.net"], "ADDRESS", "capture.example.net"),
        ] {
            let dir = tempfile::tempdir()?;
            let names: Vec<String> = names.iter().map(ToString::to_string).collect();
            let said = report(&create(&names, dir.path(), 1, CertAlgorithm::Es256, today)?);
            assert!(said.contains(&format!("--api {bind}:8443 ")), "{said}");
            assert!(
                said.contains(&format!(" https://{host}:8443/health")),
                "{said}"
            );
            assert_eq!(said.contains("needs a token"), bind == "ADDRESS", "{said}");
        }
        Ok(())
    }

    /// An existing file stays as it is, and no other is written beside it.
    #[test]
    fn an_existing_file_is_kept_and_nothing_is_written() -> Result<(), TestError> {
        let today = chrono::Utc::now().date_naive();
        for there in [CERT_FILE, SERVER_KEY_FILE, CA_FILE] {
            let dir = tempfile::tempdir()?;
            std::fs::write(dir.path().join(there), "mine")?;
            let got = create(&[], dir.path(), 1, CertAlgorithm::Both, today);
            assert!(got.is_err_and(|e| e.contains("exists")), "{there}");
            assert_eq!(std::fs::read(dir.path().join(there))?, b"mine", "{there}");
            assert_eq!(std::fs::read_dir(dir.path())?.count(), 1, "{there}");
        }
        Ok(())
    }
}
