// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Where TLS keylog bytes come from, and nothing about what they mean.
//!
//! A file, a FIFO, or a descriptor inherited from a supervisor.
//!
//! [`TlsDecryptor`](crate::capture::decrypt::TlsDecryptor) used to reach for the keylog
//! file itself, with a stat-size-and-seek that could not survive a producer
//! which truncates or replaces the file, and could not read a FIFO at all. That
//! logic lives here now, behind one type, so a live secrets producer — an eBPF
//! tool extracting master secrets from a running SIP daemon — is an ordinary
//! input rather than a special case.

use anyhow::Result;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Why a source restarted from byte zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetCause {
    /// Same inode, fewer bytes: the producer truncated in place.
    Truncated,
    /// Different inode: the producer renamed or recreated the file.
    Replaced,
}

/// The result of one poll. `lines` holds whole lines only.
#[derive(Debug, Default)]
pub struct PollOutcome {
    /// Complete keylog lines, each still carrying its trailing newline.
    pub lines: String,
    /// Set when this poll restarted from the beginning of the file.
    pub reset: Option<ResetCause>,
}

/// A file identity that survives rotation, so a new file is never read at the
/// previous file's offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    /// Device number, so two files with the same inode on different mounts
    /// are not confused for one.
    dev: u64,
    /// Inode number, which changes when a producer rotates by rename-and-create.
    ino: u64,
}

/// Keep the inherited descriptor `fd` out of every program this process starts
/// from here on.
///
/// [`KeylogSource::from_fd`] does this too, but a run adopts its key pipe late,
/// after `--archive-password-command` has run, so it calls this first.
///
/// # Errors
///
/// `EBADF`: `fd` is no open descriptor.
#[cfg(unix)]
pub fn close_on_exec(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: `F_SETFD` takes two integers and touches no memory of this
    // process; a number that is no open descriptor is EBADF. On libc: the safe
    // forms take a descriptor known to be open, and this is a number from the
    // command line.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// How this source reads, chosen once at open time.
enum Mode {
    /// A regular file, resumed by identity and offset rather than by size.
    File {
        /// Stat'ed on every poll and compared against the held handle, so a
        /// replaced path is noticed.
        path: PathBuf,
        /// The handle actually read from, held open across polls.
        ///
        /// Holding it open is what makes identity trustworthy: an open
        /// descriptor pins the inode, so the filesystem cannot hand the same
        /// inode number to the producer's replacement file. Without this, a
        /// delete-and-recreate that reuses the inode is indistinguishable from
        /// an append, and the replacement gets read at the old file's offset.
        handle: Option<std::fs::File>,
        /// Identity of `handle`, or `None` before the first successful open.
        id: Option<FileId>,
        /// Bytes already handed to the framer from the current file.
        consumed: u64,
        /// The file at `path` last refused as open to other users
        /// (`secret_files::refuse_exposed`), so the refusal is logged once per file
        /// rather than on every poll.
        refused: Option<FileId>,
    },
    /// A FIFO or an inherited descriptor. Never stat'd: a pipe's length is
    /// always zero, which is what made a size comparison unable to see queued
    /// bytes at all.
    #[cfg(unix)]
    Stream {
        /// Held open for the life of the source, in non-blocking mode.
        fd: std::os::fd::OwnedFd,
        /// Set once every writer has closed, so a dead producer is not polled.
        exhausted: bool,
    },
}

/// A source of NSS `SSLKEYLOGFILE` lines.
pub struct KeylogSource {
    /// File or stream, decided at open time and never changed.
    mode: Mode,
    /// A trailing line the producer has not finished writing. Holds key
    /// material, so it is zeroized on drop.
    partial: String,
}

impl Drop for KeylogSource {
    fn drop(&mut self) {
        self.partial.zeroize();
    }
}

impl KeylogSource {
    /// Open a keylog path in file mode.
    pub fn open_file(path: &Path) -> Result<Self> {
        Ok(Self {
            mode: Mode::File {
                path: path.to_path_buf(),
                handle: None,
                id: None,
                consumed: 0,
                refused: None,
            },
            partial: String::new(),
        })
    }

    /// Open a regular file NOW, reading from its start.
    ///
    /// For a caller about to lose the right to open it: sipnab reads the keylog
    /// while still root and then drops privileges, and a proxy's keylog is
    /// usually readable by the proxy's user alone. The held handle keeps
    /// reading what the producer appends after the drop. A producer that
    /// REPLACES the file after the drop is reopened by path, which the dropped
    /// process may no longer be allowed to do.
    ///
    /// # Errors
    ///
    /// The open failed; the error names the path and carries the system's
    /// reason.
    pub fn open_file_now(path: &Path) -> Result<Self> {
        use anyhow::Context as _;
        let file = std::fs::File::open(path)
            .with_context(|| format!("opening keylog {}", path.display()))?;
        crate::secret_files::refuse_exposed(&file)
            .with_context(|| format!("opening keylog {}", path.display()))?;
        let id = file.metadata().ok().map(|m| file_id(&m));
        Ok(Self {
            mode: Mode::File {
                path: path.to_path_buf(),
                handle: Some(file),
                id,
                consumed: 0,
                refused: None,
            },
            partial: String::new(),
        })
    }

    /// Open a regular file positioned at its current end.
    ///
    /// For callers that have just read the existing contents themselves and
    /// want only what arrives next, without re-parsing what they already hold.
    pub fn open_file_at_end(path: &Path) -> Result<Self> {
        let (id, consumed) = match std::fs::metadata(path) {
            Ok(meta) => (Some(file_id(&meta)), meta.len()),
            Err(_) => (None, 0),
        };
        Ok(Self {
            mode: Mode::File {
                path: path.to_path_buf(),
                handle: None,
                id,
                consumed,
                refused: None,
            },
            partial: String::new(),
        })
    }

    /// Whether a path is a FIFO, and so must never be read with a blocking
    /// whole-file read.
    ///
    /// Callers need this *before* they touch the path: opening a FIFO
    /// `O_RDONLY` blocks until a writer appears, so an eager "load the existing
    /// contents" pass would hang the process rather than return empty.
    pub fn is_fifo(path: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            std::fs::metadata(path).is_ok_and(|m| m.file_type().is_fifo())
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            false
        }
    }

    /// Open a path, streaming it when it is a FIFO and reading it as a file
    /// otherwise. This is what lets `--keylog /run/sip.keys` accept a pipe from
    /// a privileged producer with no change in spelling.
    pub fn open_auto(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        if Self::is_fifo(path) {
            return Self::open_fifo(path);
        }
        Self::open_file(path)
    }

    /// `O_RDONLY | O_NONBLOCK | O_CLOEXEC`.
    ///
    /// The non-blocking flag is the whole fix: on a FIFO it makes `open` return
    /// immediately with no writer present, where a plain `O_RDONLY` open blocks
    /// until one appears — inside the sweep loop that also drives dialog expiry
    /// and output flushing. Close-on-exec keeps the key pipe out of the
    /// programs sipnab starts.
    #[cfg(unix)]
    fn open_fifo(path: &Path) -> Result<Self> {
        use rustix::fs::{CWD, OFlags, openat};
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        // `openat`, as the C library's `open` does, so that a filter on system
        // calls set from outside sees the call it saw before.
        let fd =
            openat(CWD, path, flags, rustix::fs::Mode::empty()).map_err(std::io::Error::from)?;
        Ok(Self {
            mode: Mode::Stream {
                fd,
                exhausted: false,
            },
            partial: String::new(),
        })
    }

    /// Take an already-open descriptor, as inherited from a supervisor that
    /// started the privileged producer.
    ///
    /// # A started program does not hold the keys
    ///
    /// sipnab starts programs of the operator's choice (`--alert-exec`,
    /// `--on-dialog-exec`), and a program holds every descriptor that is not
    /// close-on-exec: it could read the TLS secrets, or take them from sipnab.
    /// So the duplicate and `fd` itself both become close-on-exec. That flag
    /// belongs to the descriptor number in this process, so a supervisor's own
    /// copy does not change. Standard input cannot simply close, because a
    /// program expects to have one: with `fd` 0, sipnab's standard input
    /// becomes a pipe that has ended.
    ///
    /// # The caller's status flags are left exactly as they were
    ///
    /// It is duplicated, and **the duplicate's status flags are not touched**.
    /// An earlier version set `O_NONBLOCK` on the duplicate and claimed that
    /// left the original alone; it did not. `dup` returns a distinct descriptor
    /// NUMBER, but both refer to one open-file description, and `O_NONBLOCK`
    /// belongs to that description — so a supervisor still reading the
    /// descriptor it lent sipnab began getting `EAGAIN` from a borrow. Proven
    /// by comparing `F_GETFL` before and after, which is the only way to see
    /// it: the two descriptors are unequal, so nothing about the call looks
    /// wrong.
    ///
    /// sipnab therefore reads whatever mode the caller chose. A blocking
    /// descriptor blocks, which is correct for the supervisor-fed pipe this
    /// exists for: the producer writes keys as sessions start, and a read that
    /// waits for them is the intended behavior rather than a busy loop.
    #[cfg(unix)]
    pub fn from_fd(fd: std::os::fd::RawFd) -> Result<Self> {
        close_on_exec(fd)?;
        // SAFETY: `fcntl` takes any number and answers EBADF for one that is
        // no open descriptor. What `F_DUPFD_CLOEXEC` returns otherwise is a
        // new descriptor that nothing else owns. On libc: the safe forms take
        // a descriptor known to be open, and this is a number from the command
        // line.
        //
        // Deliberately no `F_SETFL` after it. See the contract above: the flag
        // would land on the caller's descriptor too.
        let owned = unsafe {
            let dup = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0);
            if dup < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(dup)
        };
        if fd == libc::STDIN_FILENO {
            let (ended, writer) = std::io::pipe()?;
            drop(writer);
            rustix::stdio::dup2_stdin(&ended).map_err(std::io::Error::from)?;
        }
        Ok(Self {
            mode: Mode::Stream {
                fd: owned,
                exhausted: false,
            },
            partial: String::new(),
        })
    }

    /// True once a stream reached EOF and can never yield again.
    pub fn is_exhausted(&self) -> bool {
        match &self.mode {
            #[cfg(unix)]
            Mode::Stream { exhausted, .. } => *exhausted,
            Mode::File { .. } => false,
        }
    }

    /// Read whatever is new. Returns complete lines only; an unfinished
    /// trailing line is retained for the next call. Never blocks.
    pub fn poll(&mut self) -> Result<PollOutcome> {
        match &mut self.mode {
            Mode::File { .. } => self.poll_file(),
            #[cfg(unix)]
            Mode::Stream { .. } => self.poll_stream(),
        }
    }

    /// File mode: resume by identity and offset, resetting on rotation.
    fn poll_file(&mut self) -> Result<PollOutcome> {
        let Mode::File {
            path,
            handle,
            id,
            consumed,
            refused,
        } = &mut self.mode
        else {
            return Ok(PollOutcome::default());
        };

        // What the path points at NOW. The handle below still pins whatever it
        // pointed at last time, so these two disagreeing is exactly the
        // rotation signal — and because the old inode is pinned, the producer's
        // replacement cannot be handed the same inode number and masquerade as
        // an append.
        let path_id = std::fs::metadata(&*path).ok().map(|m| file_id(&m));

        let replaced = match (*id, path_id) {
            (Some(held), Some(now)) => held != now,
            // The path is gone for the moment. Keep reading the handle we hold:
            // a producer that renames before recreating has not lost us data.
            (Some(_), None) => false,
            _ => false,
        };

        if handle.is_none() || replaced {
            match std::fs::File::open(&*path) {
                Ok(f) => {
                    // The same rule as the open at startup: a key log other
                    // users can read or write is not read, also when a
                    // producer replaces the file later.
                    if let Err(e) = crate::secret_files::refuse_exposed(&f) {
                        let now = f.metadata().ok().map(|m| file_id(&m));
                        if *refused != now {
                            tracing::warn!("keylog {}: {e}; not reading it", path.display());
                            *refused = now;
                        }
                        return Ok(PollOutcome::default());
                    }
                    *refused = None;
                    *id = f.metadata().ok().map(|m| file_id(&m));
                    *handle = Some(f);
                    if replaced {
                        *consumed = 0;
                    }
                }
                Err(e) => {
                    tracing::debug!("keylog source: cannot open {}: {e}", path.display());
                    return Ok(PollOutcome::default());
                }
            }
        }

        let Some(file) = handle.as_mut() else {
            return Ok(PollOutcome::default());
        };

        let len = file.metadata()?.len();

        // Truncation is judged on the handle we are actually reading, so an
        // in-place truncate is seen even though the path never changed.
        let truncated = !replaced && len < *consumed;
        if truncated {
            *consumed = 0;
        }

        let reset = if replaced {
            Some(ResetCause::Replaced)
        } else if truncated {
            Some(ResetCause::Truncated)
        } else {
            None
        };

        if reset.is_some() {
            self.partial.zeroize();
            self.partial.clear();
        }

        let Mode::File {
            handle, consumed, ..
        } = &mut self.mode
        else {
            return Ok(PollOutcome::default());
        };
        let Some(file) = handle.as_mut() else {
            return Ok(PollOutcome::default());
        };

        if len <= *consumed {
            return Ok(PollOutcome {
                lines: String::new(),
                reset,
            });
        }

        // Bounded read: exactly the bytes observed at stat time. Reading to EOF
        // would consume bytes written during the read and then re-read them on
        // the next poll, which is where unbounded duplicate growth came from.
        let want = usize::try_from(len - *consumed).unwrap_or(usize::MAX);
        file.seek(SeekFrom::Start(*consumed))?;
        let mut buf = vec![0u8; want];
        let got = read_full(file, &mut buf)?;
        buf.truncate(got);
        *consumed += got as u64;

        let lines = self.frame(&buf);
        buf.zeroize();
        Ok(PollOutcome { lines, reset })
    }

    /// Stream mode: drain the descriptor until it would block or ends.
    #[cfg(unix)]
    fn poll_stream(&mut self) -> Result<PollOutcome> {
        use rustix::io::Errno;

        let Mode::Stream { fd, exhausted } = &mut self.mode else {
            return Ok(PollOutcome::default());
        };
        if *exhausted {
            return Ok(PollOutcome::default());
        }

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match rustix::io::read(&*fd, &mut chunk) {
                // Every writer closed. Not an error: the producer exited.
                Ok(0) => {
                    *exhausted = true;
                    break;
                }
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                // No writer yet, or nothing queued. Both are ordinary.
                Err(Errno::WOULDBLOCK) => break,
                Err(Errno::INTR) => {}
                Err(e) => return Err(std::io::Error::from(e).into()),
            }
        }
        chunk.zeroize();

        let lines = self.frame(&raw);
        raw.zeroize();
        Ok(PollOutcome { lines, reset: None })
    }

    /// Split raw bytes into whole lines, carrying an unfinished tail forward.
    fn frame(&mut self, buf: &[u8]) -> String {
        if buf.is_empty() && self.partial.is_empty() {
            return String::new();
        }
        let text = String::from_utf8_lossy(buf);
        let mut pending = std::mem::take(&mut self.partial);
        pending.push_str(&text);
        match pending.rfind('\n') {
            Some(cut) => {
                self.partial = pending[cut + 1..].to_string();
                pending.truncate(cut + 1);
                pending
            }
            None => {
                self.partial = pending;
                String::new()
            }
        }
    }
}

/// Read the device and inode that identify a file across rotation.
#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

/// Platforms without a stable inode identity detect rotation by shrink alone.
#[cfg(not(unix))]
fn file_id(_meta: &std::fs::Metadata) -> FileId {
    // No stable inode identity, so rotation is detected by shrink alone.
    FileId { dev: 0, ino: 0 }
}

/// Read until the buffer is full or the file ends.
///
/// A single `read` may return short without an error, which would otherwise
/// desynchronize the consumed offset from what was actually parsed.
fn read_full(f: &mut std::fs::File, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            got => n += got,
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    type TestError = Box<dyn std::error::Error>;

    /// There is no `hex` crate in this tree, so encode by hand.
    fn hex32(b: u8) -> String {
        (0..32).map(|_| format!("{b:02x}")).collect()
    }

    /// A keylog line the real parser accepts, so the tests assert the effect —
    /// a usable secret arrived — rather than "some bytes moved".
    fn line(tag: u8) -> String {
        format!("CLIENT_TRAFFIC_SECRET_0 {} {}\n", hex32(tag), hex32(0x11))
    }

    #[cfg(unix)]
    fn mkfifo(path: &std::path::Path) -> std::io::Result<()> {
        crate::test_utils::mkfifo(path, 0o600)
    }

    #[test]
    fn growing_file_yields_only_new_lines() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        crate::test_utils::write_private(&path, line(1))?;

        let mut src = KeylogSource::open_file(&path)?;
        let first = src.poll()?;
        assert_eq!(first.lines.lines().count(), 1, "first poll reads the file");
        assert!(first.reset.is_none());

        let mut f = std::fs::OpenOptions::new().append(true).open(&path)?;
        f.write_all(line(2).as_bytes())?;

        let second = src.poll()?;
        assert_eq!(
            second.lines.lines().count(),
            1,
            "second poll reads ONLY the appended line, not the whole file"
        );
        Ok(())
    }

    #[test]
    fn quiet_file_yields_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        crate::test_utils::write_private(&path, line(1))?;
        let mut src = KeylogSource::open_file(&path)?;
        src.poll()?;
        assert!(src.poll()?.lines.is_empty(), "no new bytes, no lines");
        Ok(())
    }

    #[test]
    fn truncation_resets_and_reloads_the_keys() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        crate::test_utils::write_private(&path, format!("{}{}", line(1), line(2)))?;

        let mut src = KeylogSource::open_file(&path)?;
        assert_eq!(src.poll()?.lines.lines().count(), 2);

        // The producer rotates by truncating in place and writing one new key.
        crate::test_utils::write_private(&path, line(3))?;

        let out = src.poll()?;
        assert!(
            matches!(out.reset, Some(ResetCause::Truncated)),
            "a shrink with the same inode is a truncation"
        );
        assert_eq!(
            out.lines.lines().count(),
            1,
            "the post-truncation key is DELIVERED, not skipped for the rest of the run"
        );
        Ok(())
    }

    #[test]
    fn replacement_resets_and_reloads_the_keys() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        crate::test_utils::write_private(&path, format!("{}{}", line(1), line(2)))?;

        let mut src = KeylogSource::open_file(&path)?;
        assert_eq!(src.poll()?.lines.lines().count(), 2);

        // The producer rotates by rename-and-create: new inode, and longer than
        // the old file, so a size comparison alone reads it at a stale offset.
        std::fs::remove_file(&path)?;
        crate::test_utils::write_private(&path, format!("{}{}{}", line(3), line(4), line(5)))?;

        let out = src.poll()?;
        assert!(
            matches!(out.reset, Some(ResetCause::Replaced)),
            "a different inode is a replacement, not a growth"
        );
        assert_eq!(
            out.lines.lines().count(),
            3,
            "all three keys from the NEW file arrive, none read at a stale offset"
        );
        Ok(())
    }

    /// A producer that replaces the key log with a file every user can read
    /// gets no line read from it, as `open_file_now` refuses such a file at
    /// startup; a private replacement after it is read again.
    #[test]
    #[cfg(unix)]
    fn a_replacement_other_users_can_read_is_not_read() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        crate::test_utils::write_private(&path, line(1))?;
        let mut src = KeylogSource::open_file(&path)?;
        assert_eq!(
            src.poll()?.lines.lines().count(),
            1,
            "the private file is read"
        );

        std::fs::remove_file(&path)?;
        std::fs::write(&path, format!("{}{}", line(2), line(3)))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(
            src.poll()?.lines.is_empty(),
            "a world-readable replacement is not read"
        );
        assert!(src.poll()?.lines.is_empty(), "nor on the next poll");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            src.poll()?.lines.lines().count(),
            2,
            "once private, the replacement is read whole"
        );
        Ok(())
    }

    /// `open_file_now` refuses a key log every user can read, naming the mode.
    #[test]
    #[cfg(unix)]
    fn a_key_log_other_users_can_read_is_refused_at_open() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        std::fs::write(&path, line(1))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o604))?;
        let err = KeylogSource::open_file_now(&path)
            .err()
            .ok_or("a world-readable key log must be refused")?;
        assert!(
            format!("{err:#}").contains("can be read by every user (mode 0604)"),
            "names the exposure and the mode: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn a_line_split_across_polls_is_delivered_exactly_once() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl");
        let whole = line(1);
        let (head, tail) = whole.split_at(20);

        crate::test_utils::write_private(&path, head)?;
        let mut src = KeylogSource::open_file(&path)?;
        assert!(
            src.poll()?.lines.is_empty(),
            "a partial line is retained, never emitted half-formed"
        );

        let mut f = std::fs::OpenOptions::new().append(true).open(&path)?;
        f.write_all(tail.as_bytes())?;

        let out = src.poll()?;
        assert_eq!(
            out.lines, whole,
            "the completed line arrives intact, exactly once"
        );
        assert!(src.poll()?.lines.is_empty(), "and is not delivered again");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn a_fifo_with_no_writer_returns_immediately() -> Result<(), TestError> {
        // THE REGRESSION: `File::open` on a FIFO O_RDONLY blocks until a writer
        // appears, and this runs inside the packet sweep loop. Measured before
        // the fix: `timeout 2 cat kl.fifo` exits 124.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl.fifo");
        mkfifo(&path)?;

        let started = std::time::Instant::now();
        let mut src = KeylogSource::open_auto(&path)?;
        let out = src.poll()?;
        assert!(out.lines.is_empty());
        // A blocking open never returns here (no writer ever appears), so the
        // bound only has to tell a return from a hang; one second was inside
        // what a loaded host adds to any call (seen: 1.5 s at load 36).
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "opening and polling a writerless FIFO must not block the packet loop: {:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn a_fifo_delivers_keys_a_size_check_could_never_see() -> Result<(), TestError> {
        // THE REGRESSION: a FIFO stats as length 0 however much is queued, so
        // `current_size <= last_keylog_size` held forever and returned Ok(0).
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl.fifo");
        mkfifo(&path)?;

        let mut src = KeylogSource::open_auto(&path)?;

        let mut w = std::fs::OpenOptions::new().write(true).open(&path)?;
        w.write_all(line(7).as_bytes())?;
        w.flush()?;

        let mut got = String::new();
        for _ in 0..50 {
            got.push_str(&src.poll()?.lines);
            if !got.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            got.lines().count(),
            1,
            "the key written to the FIFO arrived"
        );
        Ok(())
    }

    /// The whole point of `--keylog-fd`: a producer writes secrets into a pipe
    /// and the DECRYPTOR ends up holding them, with nothing on disk.
    ///
    /// Asserts the effect — `keylog_entry_count` rises — rather than that some
    /// bytes were read.
    #[test]
    #[cfg(unix)]
    fn secrets_sent_down_a_pipe_reach_the_decryptor() -> Result<(), TestError> {
        use crate::capture::decrypt::TlsDecryptor;
        use std::os::fd::AsRawFd;

        let (reader, mut writer) = std::io::pipe()?;

        let mut decryptor = TlsDecryptor::new(None, crate::analysis_crypto::default_backend())
            .map_err(|e| format!("decryptor: {e:?}"))?;
        decryptor.set_keylog_source(
            KeylogSource::from_fd(reader.as_raw_fd())
                .map_err(|e| format!("adopt the read end: {e:?}"))?,
        );
        assert_eq!(decryptor.keylog_entry_count(), 0, "nothing yet");

        // `from_fd` duplicated it, so the source reads on without ours.
        drop(reader);
        writer.write_all(line(3).as_bytes())?;
        drop(writer);

        let mut loaded = 0;
        for _ in 0..50 {
            loaded += decryptor
                .poll_keylog_file()
                .map_err(|e| format!("poll: {e:?}"))?;
            if loaded > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        assert_eq!(loaded, 1, "the secret written to the pipe was loaded");
        assert_eq!(
            decryptor.keylog_entry_count(),
            1,
            "and the decryptor holds it, with nothing written to disk"
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn a_stream_reports_exhaustion_when_the_producer_exits() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("kl.fifo");
        mkfifo(&path)?;
        let mut src = KeylogSource::open_auto(&path)?;

        {
            let mut w = std::fs::OpenOptions::new().write(true).open(&path)?;
            w.write_all(line(8).as_bytes())?;
        } // the writer closes, so the next read sees EOF

        let mut got = String::new();
        for _ in 0..50 {
            got.push_str(&src.poll()?.lines);
            if src.is_exhausted() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            got.lines().count(),
            1,
            "the last key is not lost to the EOF"
        );
        assert!(
            src.is_exhausted(),
            "a closed producer is reported, not polled forever"
        );
        Ok(())
    }
}

#[cfg(all(test, unix, feature = "tls"))]
mod fd_contract_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// **The caller's descriptor must come back exactly as it went in.**
    ///
    /// `dup` returns a distinct descriptor NUMBER but both refer to the same
    /// open-file description, and `O_NONBLOCK` is a property of that
    /// description rather than of the number. So setting it on the duplicate
    /// sets it on the caller's too, and a supervisor that handed sipnab a
    /// descriptor it still reads starts getting `EAGAIN` from a borrow.
    ///
    /// Compares `F_GETFL` before and after, which is the only way to see it:
    /// the two descriptors are not equal, so nothing about the call LOOKS
    /// wrong.
    #[test]
    fn from_fd_does_not_change_the_callers_descriptor_flags() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let path = dir.path().join("keys.log");
        std::fs::write(&path, b"").map_err(|e| format!("create: {e:?}"))?;
        let file = std::fs::File::open(&path).map_err(|e| format!("open: {e:?}"))?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        let nonblocking = || -> std::io::Result<bool> {
            let flags = rustix::fs::fcntl_getfl(&file)?;
            Ok(flags.contains(rustix::fs::OFlags::NONBLOCK))
        };
        assert!(
            !nonblocking()?,
            "the fixture must start BLOCKING or this test proves nothing"
        );

        let source = KeylogSource::from_fd(fd).map_err(|e| format!("from_fd: {e:?}"))?;

        let after = nonblocking()?;
        drop(source);
        assert!(
            !after,
            "from_fd set O_NONBLOCK on the CALLER's descriptor. `dup` shares the \
             open-file description, so F_SETFL on the duplicate changes both — \
             the doc comment promises the opposite"
        );
        Ok(())
    }

    /// A number that is no open descriptor is refused with the kernel's own
    /// words for it, not a panic: the operator types it on the command line.
    #[test]
    fn a_number_that_is_no_descriptor_is_refused() -> Result<(), TestError> {
        for fd in [-1, i32::MIN, i32::MAX] {
            let e = KeylogSource::from_fd(fd)
                .err()
                .ok_or("a descriptor nobody opened was adopted")?;
            assert!(e.to_string().contains("Bad file descriptor"), "{fd}: {e}");
        }
        Ok(())
    }
}
