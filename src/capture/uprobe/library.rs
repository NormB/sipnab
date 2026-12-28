// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Opening a library to probe, when another process chose it.
//!
//! Discovery lists every file with a TLS library's name that any process has
//! mapped, and any local user can map a file of that name. sipnab reads them
//! as root. So a discovered library is opened once, checked through that one
//! descriptor, and probed through it too: a path is looked up again each time
//! it is used, and the offset sipnab computed from one file must not be used
//! on another put in its place.
//!
//! A library the operator named is the operator's choice, and none of this
//! applies to it.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Largest discovered library sipnab reads: 64 MiB.
///
/// The file is read whole to find one symbol, and its owner chooses its size;
/// a sparse file has any size at no cost. A `libssl` is about 1 MiB, and a
/// wolfSSL built with its debug information is under 30.
pub const MAX_DISCOVERED_LIBRARY_BYTES: u64 = 64 * 1024 * 1024;

/// The function to probe in one library.
#[derive(Debug)]
pub struct Located {
    /// The path that names the library to the kernel. For a discovered one it
    /// is the open descriptor, and is valid while this value lives.
    pub path: String,
    /// The function's offset in the file.
    pub offset: u64,
    /// The descriptor `path` names, for a discovered library.
    _open: Option<File>,
}

/// Find `symbol` in `library`.
///
/// # Arguments
///
/// * `discovered`: the inode discovery found, or `None` for a library the
///   operator named.
///
/// # Errors
///
/// Why the library cannot be probed, without its path. For a discovered one
/// that includes a file that is no longer the one the process mapped, that is
/// not a regular file, or that is larger than [`MAX_DISCOVERED_LIBRARY_BYTES`].
pub fn locate(library: &Path, symbol: &str, discovered: Option<u64>) -> io::Result<Located> {
    let Some(inode) = discovered else {
        let elf = std::fs::read(library)?;
        return Ok(Located {
            path: library.display().to_string(),
            offset: offset_in(&elf, symbol)?,
            _open: None,
        });
    };
    // O_PATH names the file without opening it: opening a FIFO waits for a
    // writer that never comes, and opening a device can act on it. The path in
    // a process's map is the file's own, so its last part is never a link.
    let named = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(library)?;
    let meta = named.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    if meta.ino() != inode {
        return Err(io::Error::other(
            "it is no longer the file the process has mapped",
        ));
    }
    // The file just checked, whatever the path names by now.
    let file = File::open(format!("/proc/self/fd/{}", named.as_raw_fd()))?;
    let elf = read_bounded(&file, meta.len())?;
    Ok(Located {
        path: format!("/proc/self/fd/{}", file.as_raw_fd()),
        offset: offset_in(&elf, symbol)?,
        _open: Some(file),
    })
}

/// Read `file`, which said it holds `len` bytes, within the size limit. The
/// limit holds for what is read as well: the file can grow meanwhile.
fn read_bounded(file: &File, len: u64) -> io::Result<Vec<u8>> {
    let mut elf = Vec::new();
    if len <= MAX_DISCOVERED_LIBRARY_BYTES {
        file.take(MAX_DISCOVERED_LIBRARY_BYTES + 1)
            .read_to_end(&mut elf)?;
        if elf.len() as u64 <= MAX_DISCOVERED_LIBRARY_BYTES {
            return Ok(elf);
        }
    }
    Err(io::Error::other(format!(
        "it is larger than the {} MiB sipnab reads of a library it found",
        MAX_DISCOVERED_LIBRARY_BYTES / (1024 * 1024)
    )))
}

/// The file offset of `symbol` in `elf`.
fn offset_in(elf: &[u8], symbol: &str) -> io::Result<u64> {
    super::elf::function_file_offset(elf, symbol).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Why `path` cannot be probed as a library discovery found.
    fn refusal(path: &Path, inode: u64) -> Result<String, TestError> {
        Ok(locate(path, "SSL_write", Some(inode))
            .err()
            .ok_or("refused")?
            .to_string())
    }

    /// SECURITY. A library a local user made larger than any real one is
    /// refused before its bytes are read, and one that grows while it is read
    /// is refused as well.
    #[test]
    fn an_oversized_library_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("libssl.so.3");
        let file = File::create(&path)?;
        // Sparse: no disk space is used, whatever the size.
        file.set_len(1 << 40)?;
        let inode = file.metadata()?.ino();

        let why = refusal(&path, inode)?;
        assert!(why.contains("larger than the 64 MiB"), "{why}");

        file.set_len(MAX_DISCOVERED_LIBRARY_BYTES + 1)?;
        let grown = read_bounded(&File::open(&path)?, 1)
            .err()
            .ok_or("the size it said is not trusted")?;
        assert!(grown.to_string().contains("larger than"), "{grown}");
        Ok(())
    }

    /// SECURITY. What is no regular file is refused without waiting on it: a
    /// FIFO with no writer would hold the start of the capture for good.
    #[test]
    fn a_discovered_path_that_is_no_file_is_refused_at_once() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("libssl.so.3");
        let made = std::process::Command::new("mkfifo").arg(&path).status()?;
        assert!(made.success(), "mkfifo");
        let inode = std::fs::metadata(&path)?.ino();

        let why = refusal(&path, inode)?;
        assert!(why.contains("not a regular file"), "{why}");
        Ok(())
    }

    /// SECURITY. A file put in the place of the one a process mapped is
    /// refused, whatever it holds.
    #[test]
    fn a_library_replaced_since_discovery_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("libssl.so.3");
        std::fs::write(&path, b"another file")?;
        let other = std::fs::metadata(&path)?.ino().wrapping_add(1);

        let why = refusal(&path, other)?;
        assert!(why.contains("no longer the file"), "{why}");
        Ok(())
    }

    /// A discovered library is probed through the descriptor it was read
    /// from, so a file put in its place afterwards is not what is probed.
    #[test]
    fn a_discovered_library_is_named_by_its_descriptor() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("libssl.so.3");
        std::fs::write(
            &path,
            super::super::elf::tests::elf_with_symbol("SSL_write", 0x12345),
        )?;
        let inode = std::fs::metadata(&path)?.ino();

        let found = locate(&path, "SSL_write", Some(inode))?;
        std::fs::rename(&path, dir.path().join("moved"))?;
        std::fs::write(&path, b"another file")?;

        assert_eq!(found.offset, 0x2345, "the symbol's offset");
        assert_eq!(
            std::fs::metadata(&found.path)?.ino(),
            inode,
            "{} still names the file that was read",
            found.path
        );
        let named = locate(&dir.path().join("moved"), "SSL_write", None)?;
        assert_eq!(
            named.path,
            dir.path().join("moved").display().to_string(),
            "a library the operator named keeps its path"
        );
        Ok(())
    }
}
