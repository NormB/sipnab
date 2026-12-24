// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab cert create`: the command line of the command that makes a
//! certificate for sipnab's own HTTPS listeners.
//!
//! A command of its own, not flags of [`super::Cli`], for the reason
//! `sipnab g729` is one: it shares none of a capture run's flags, and
//! `src/main.rs` dispatches it before the capture command line is parsed.

use std::path::PathBuf;

/// The names of a certificate made without `--name`: this machine, for a
/// first try.
pub const DEFAULT_NAMES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// `sipnab cert`: certificates for sipnab's HTTPS listeners.
#[derive(clap::Parser, Debug)]
#[command(
    name = "sipnab cert",
    about = "Make a certificate for sipnab's HTTPS listeners (docs/auth.md)"
)]
pub struct CertCli {
    /// What to do.
    #[command(subcommand)]
    pub command: CertCommand,
}

/// The `sipnab cert` commands.
#[derive(clap::Subcommand, Debug)]
pub enum CertCommand {
    /// Make a certificate and its key, for a first try or a private network.
    ///
    /// Writes cert.pem, key.pem (mode 0600) and ca.pem into --dir. A listener
    /// takes the first two (--api-tls-cert, --api-tls-key); a client trusts
    /// ca.pem, its CA file. There are two certificates in cert.pem: a
    /// post-quantum one, with ML-DSA-65 of FIPS 204, and a classical one, with
    /// ECDSA and P-256, for clients without ML-DSA. A listener gives each
    /// client the one it can check. The keys that signed them are not kept, so
    /// ca.pem vouches for these certificates alone. Exits 2 when one of the files
    /// exists: nothing is overwritten.
    /// Where your organization runs a CA, use its certificates instead.
    Create {
        /// A host name or IP address clients connect to (repeatable). Default:
        /// localhost, 127.0.0.1 and ::1.
        #[arg(long, value_name = "NAME")]
        name: Vec<String>,
        /// The directory to write the three files into, created when absent.
        #[arg(long, value_name = "DIR")]
        dir: PathBuf,
        /// Days until the certificate expires.
        #[arg(long, value_name = "N", default_value_t = 365,
              value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: u32,
        /// Which certificates to make. A client without ML-DSA cannot connect
        /// to a listener that has only the one with it.
        #[arg(long, value_name = "ALGORITHM", default_value = "both")]
        algorithm: CertAlgorithm,
    },
}

/// Which certificates `sipnab cert create` makes.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertAlgorithm {
    /// One of each.
    Both,
    /// Post-quantum: ML-DSA-65 of FIPS 204.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// Classical: ECDSA with P-256.
    Es256,
}
