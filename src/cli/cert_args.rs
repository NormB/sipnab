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
    /// ca.pem, its CA file. The key that signed cert.pem is not kept, so
    /// ca.pem vouches for this one certificate. Exits 2 when one of the files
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
    },
}
