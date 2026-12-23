// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
// The library's production-path panic policy (tests exempt via clippy.toml).
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

#[cfg(feature = "fleet")]
pub mod positions;
pub mod private_file;
#[cfg(feature = "fleet")]
pub mod seal;
