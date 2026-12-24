// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Opening a canonical path through no symbolic link.
//!
//! A tool that checks where a path leads and then opens it takes two steps,
//! and a local user who can change links between them can swap the file, or
//! a directory above it, for a link that leads somewhere else. The MCP file
//! tools hand this module a path that is already canonical (every link
//! resolved, every component checked to lie inside `--mcp-file-root`), and
//! the open refuses a link in ANY component of it. A swap after the check
//! then fails the open instead of redirecting it.
//!
//! - On Linux 5.6 and later the kernel enforces it in the open itself:
//!   `openat2(2)` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
//! - So does macOS 11 and later: `open(2)` with `O_NOFOLLOW_ANY`.
//! - Elsewhere, or where `openat2` is missing or filtered (`ENOSYS`,
//!   `EPERM`), the path is opened with `O_NOFOLLOW` and checked after the
//!   open: it must still be its own canonical form and name the file the
//!   descriptor holds (same device and inode). A read that fails the check
//!   is refused. A file created that fails it has already been created
//!   wherever the swapped link led, so on those systems a narrow window
//!   remains for writes.

use std::path::Path;

/// What the open is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read-only and non-blocking, so a FIFO put at the path does not hang
    /// the caller.
    Read,
    /// Write a new file, with these Unix permission bits before the umask;
    /// anything already at the path, a link included, fails the open.
    CreateNew(u32),
    /// Read and write a file that is there; non-blocking, as [`Self::Read`].
    Update,
    /// Append to a file that is there; non-blocking, as [`Self::Read`].
    Append,
}

/// The flag of `open(2)` that refuses a link in any component of the path.
///
/// The vendor is named because `scripts/check-non-linux.sh` compiles the
/// macOS arms on Linux, whose `libc` has no such flag.
#[cfg(all(target_os = "macos", target_vendor = "apple"))]
const NO_FOLLOW: i32 = libc::O_NOFOLLOW_ANY;
/// The flag of `open(2)` that refuses a link in the last component; the check
/// after the open finds one above it.
#[cfg(not(all(target_os = "macos", target_vendor = "apple")))]
const NO_FOLLOW: i32 = libc::O_NOFOLLOW;

/// Open `path`, a canonical path, as `access` says, through no symbolic
/// link in any of its components.
///
/// # Errors
///
/// What the open returned. A link in any component is `ELOOP` (Linux) or,
/// after the open, [`std::io::ErrorKind::PermissionDenied`] naming the swap.
pub fn open(path: &Path, access: Access) -> std::io::Result<std::fs::File> {
    #[cfg(target_os = "linux")]
    match openat2_no_symlinks(path, access) {
        Ok(file) => return Ok(file),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {}
        Err(e) => return Err(e),
    }
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = std::fs::OpenOptions::new();
        match access {
            Access::Read => {
                opts.read(true).custom_flags(NO_FOLLOW | libc::O_NONBLOCK);
            }
            Access::CreateNew(bits) => {
                opts.write(true)
                    .create_new(true)
                    .mode(bits)
                    .custom_flags(NO_FOLLOW);
            }
            Access::Update => {
                opts.read(true)
                    .write(true)
                    .custom_flags(NO_FOLLOW | libc::O_NONBLOCK);
            }
            Access::Append => {
                opts.append(true).custom_flags(NO_FOLLOW | libc::O_NONBLOCK);
            }
        }
        opts.open(path)?
    };
    // A path through no link is its own canonical form, once made absolute.
    let absolute = std::path::absolute(path)?;
    if path.canonicalize()? != absolute || !same_file(&file, path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} changed while it was opened: a link was swapped in",
                path.display()
            ),
        ));
    }
    Ok(file)
}

/// Whether `file` is the file at `path`: the same device and inode.
fn same_file(file: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (file.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(held), Ok(named)) => held.dev() == named.dev() && held.ino() == named.ino(),
        _ => false,
    }
}

/// `openat2(2)` of `path` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
///
/// # Errors
///
/// What `openat2` returned: `ELOOP` for a link in any component, `ENOSYS`
/// on a kernel without `openat2`.
#[cfg(target_os = "linux")]
fn openat2_no_symlinks(path: &Path, access: Access) -> std::io::Result<std::fs::File> {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let (flags, mode) = match access {
        Access::Read => (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC, 0),
        Access::CreateNew(bits) => (
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            u64::from(bits),
        ),
        Access::Update => (libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC, 0),
        Access::Append => (
            libc::O_WRONLY | libc::O_APPEND | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0,
        ),
    };
    // SAFETY: `open_how` is three integers, for which all-zero is valid; the
    // fields the call reads are set below.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::from(flags.unsigned_abs());
    how.mode = mode;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: `c_path` is a NUL-terminated path and `how` an `open_how` of
    // the size passed, both of which outlive the call; openat2(2) reads them
    // and writes nothing through them.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            std::ptr::addr_of!(how),
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd =
        i32::try_from(rc).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    // SAFETY: `fd` is the descriptor openat2(2) just returned; nothing else
    // owns it.
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// The refusals the rule exists for, driven on real files.
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A canonical scratch directory holding `a.pcap` and `sub/`.
    fn fixture() -> Result<(tempfile::TempDir, std::path::PathBuf), TestError> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        std::fs::write(root.join("a.pcap"), b"inside")?;
        std::fs::create_dir(root.join("sub"))?;
        Ok((dir, root))
    }

    /// A plain canonical path opens for reading, and a new file is created.
    #[test]
    fn a_path_with_no_link_opens() -> Result<(), TestError> {
        let (_dir, root) = fixture()?;
        let mut text = String::new();
        std::io::Read::read_to_string(&mut open(&root.join("a.pcap"), Access::Read)?, &mut text)?;
        assert_eq!(text, "inside", "the file read is the one named");
        open(&root.join("sub").join("new.pcap"), Access::CreateNew(0o600))?;
        assert!(
            root.join("sub").join("new.pcap").is_file(),
            "the new file is where the path says"
        );
        Ok(())
    }

    /// A directory swapped for a link out of the root, after the path was
    /// checked, fails both the read and the create, and nothing is created
    /// where the link leads.
    #[test]
    fn a_directory_swapped_for_a_link_is_refused() -> Result<(), TestError> {
        let (_dir, root) = fixture()?;
        let outside = tempfile::tempdir()?;
        std::fs::write(outside.path().join("secret.pcap"), b"outside")?;
        std::fs::remove_dir(root.join("sub"))?;
        std::os::unix::fs::symlink(outside.path(), root.join("sub"))?;

        assert!(
            open(&root.join("sub").join("secret.pcap"), Access::Read).is_err(),
            "a read through the swapped link is refused"
        );
        let created = open(&root.join("sub").join("new.pcap"), Access::CreateNew(0o600));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(
            created.is_err() && !outside.path().join("new.pcap").exists(),
            "a create through the swapped link is refused before anything is made"
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert!(
            created.is_err(),
            "a create through the swapped link is refused"
        );
        Ok(())
    }

    /// A link at the final name is refused too, dangling or not.
    #[test]
    fn a_link_at_the_name_is_refused() -> Result<(), TestError> {
        let (_dir, root) = fixture()?;
        std::os::unix::fs::symlink(root.join("a.pcap"), root.join("link.pcap"))?;
        assert!(
            open(&root.join("link.pcap"), Access::Read).is_err(),
            "a link at the name is not followed"
        );
        std::os::unix::fs::symlink(root.join("gone"), root.join("dangling.pcap"))?;
        assert!(
            open(&root.join("dangling.pcap"), Access::CreateNew(0o600)).is_err(),
            "a dangling link at the name is not written through"
        );
        assert!(
            !root.join("gone").exists(),
            "nothing was created at its target"
        );
        Ok(())
    }
}
