// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Writes the synthetic capture fixtures from their generator.
//!
//! Run with: cargo run --features native --bin gen_fixture
//!
//! The builders live in `tests/support/synthetic_captures.rs`, which
//! `tests/synthetic_captures_test.rs` also includes, so the bytes this writes
//! and the bytes the suite checks come from one definition. The test only
//! compares; this binary is the one thing that writes.

// No abort on a production path; tests are exempt through clippy.toml.
// tests/production_abort_lints_test.rs checks every crate root states this.
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

#[path = "../../tests/support/codecs.rs"]
mod codecs;
#[path = "../../tests/support/synthetic_captures.rs"]
mod synthetic_captures;

fn main() -> std::io::Result<()> {
    let root = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let root = std::path::PathBuf::from(root);
    for owned in synthetic_captures::OWNED {
        let path = root.join(owned.path);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| {
                std::io::Error::new(e.kind(), format!("create {}: {e}", dir.display()))
            })?;
        }
        let bytes = (owned.build)();
        std::fs::write(&path, &bytes)
            .map_err(|e| std::io::Error::new(e.kind(), format!("write {}: {e}", path.display())))?;
        println!("{}: {} bytes", owned.path, bytes.len());
    }
    Ok(())
}
