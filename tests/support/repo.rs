// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The repository root, one definition for every test binary.
//!
//! Include it with `#[path = "support/repo.rs"] mod repo;` and
//! `use repo::repo;`. A support module includes it with
//! `#[path = "repo.rs"] mod repo_root;` and re-exports `repo`.

use std::path::Path;

/// The repository root, taken from `CARGO_MANIFEST_DIR`.
#[must_use]
pub fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}
