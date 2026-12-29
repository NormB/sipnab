// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab completions SHELL`: the command form of `--completions SHELL`,
//! the form most tools have.

/// `sipnab completions`: a shell completion script on stdout.
#[derive(clap::Parser, Debug)]
#[command(
    name = "sipnab completions",
    about = "Print a shell completion script (the same as sipnab --completions SHELL)"
)]
pub struct CompletionsCli {
    /// The shell to write it for.
    pub shell: clap_complete::Shell,
}
