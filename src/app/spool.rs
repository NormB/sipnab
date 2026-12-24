// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A spool: a directory of files waiting to be delivered over HTTP, each
//! delivered or refused on its own, in name order.
//!
//! Two senders use it: the vCon forwarder (`--vcon-forward`), which
//! delivers the containers a capture wrote, and a fleet member
//! (`[fleet] report_url`), which delivers its heartbeats to a fleet center.
//! The rules a file is read, written, retried and judged by live here once,
//! so the two cannot read one spool two ways.

use std::io::Write as _;
use std::path::Path;
use std::time::Duration;
#[cfg(feature = "vcon")]
use std::time::Instant;

/// How often the wait between passes asks whether a stop was requested.
///
/// Not a setting: it changes nothing that is sent or when, only how soon
/// after SIGTERM or SIGINT a sender returns, which is at most this long.
#[cfg(feature = "vcon")]
const STOP_POLL_STEP: Duration = Duration::from_millis(100);

/// The files waiting in `spool`, by name, sorted.
///
/// A waiting file is a regular file whose name ends in `.json` and does not
/// start with a dot. sipnab stages every write as `.<name>.partial` and
/// renames it into place, so neither rule ever selects a half-written file.
/// Directories (the delivered and failed ones among them), symbolic links and
/// names that are not UTF-8 are passed over.
///
/// # Errors
///
/// The directory cannot be read.
pub fn pending(spool: &Path) -> std::io::Result<Vec<String>> {
    pending_with(spool, |name| name.ends_with(".json"))
}

/// [`pending`] for a spool whose waiting files are the ones `waits` names:
/// the same rules, with `waits` in the place of the `.json` ending.
///
/// # Errors
///
/// The directory cannot be read.
pub fn pending_with(spool: &Path, waits: impl Fn(&str) -> bool) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(spool)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || !waits(&name) {
            continue;
        }
        if entry.file_type()?.is_file() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// How long a file waits after its `attempts`-th failed try:
/// `first_secs`, then doubling, never more than `cap_secs`.
#[must_use]
pub fn backoff_delay(attempts: u32, first_secs: u64, cap_secs: u64) -> Duration {
    let doublings = attempts.saturating_sub(1).min(u64::BITS - 1);
    let secs = first_secs.saturating_mul(1u64 << doublings);
    Duration::from_secs(secs.min(cap_secs))
}

/// What an HTTP status means for the file that drew it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// `2xx`: the store accepted it.
    Delivered,
    /// A `4xx` that a retry will not change.
    Refused,
    /// `5xx`, or a status this client does not act on: try later.
    Retry,
    /// `409` with a replace URL: PUT it there.
    Replace,
    /// `401` or `403`: the store refuses the credentials or the client, for
    /// every container alike. Stop.
    Halt,
}

/// Classify a status. `can_replace` is whether a replace URL is set;
/// `delivered` is the inclusive range of statuses that count as delivered
/// (the vCon forwarder's `KindFacts::delivered`, or `(200, 299)`). Any other
/// `2xx` is retried.
#[must_use]
pub fn classify(status: u16, can_replace: bool, delivered: (u16, u16)) -> Verdict {
    match status {
        s if (delivered.0..=delivered.1).contains(&s) => Verdict::Delivered,
        401 | 403 => Verdict::Halt,
        409 if can_replace => Verdict::Replace,
        400..=499 => Verdict::Refused,
        _ => Verdict::Retry,
    }
}

/// Write `bytes` to `path` by staging a dot-prefixed sibling and renaming it,
/// so a reader never sees half a record, then sync the directory, so the
/// rename survives a crash.
///
/// # Errors
///
/// The staged file cannot be written, synced or renamed (it is then
/// removed), or the directory cannot be synced: then the record is at `path`
/// and the error says it may not survive a crash
/// ([`crate::capture::atomic::sync_parent_dir`]).
///
/// The vCon forwarder's: a fleet member's spool writes `write_private`.
#[cfg(any(feature = "vcon", test))]
pub(crate) fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_staged(path, bytes, None)
}

/// `write_atomically` for a file only its owner may read: created `0600`
/// whatever the process umask, so a record waits as private as the spool
/// directory it sits in ([`create_private_dir`]).
///
/// # Errors
///
/// As `write_atomically`.
#[cfg(feature = "api")]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_staged(path, bytes, Some(0o600))
}

/// Move the private file `from` to `to`, a directory of the same spool.
///
/// The kernel refuses a rename from one directory to another inside a path
/// sandbox (`crate::sandbox::handled_access_fs`), with the error of a move
/// between file systems. The file is then written anew and the old one
/// removed: it exists twice for a moment, and is never lost.
///
/// # Errors
///
/// The file cannot be moved, or read, written and removed.
#[cfg(feature = "api")]
pub(crate) fn move_private(from: &Path, to: &Path) -> std::io::Result<()> {
    move_private_by(from, to, |from, to| std::fs::rename(from, to))
}

/// [`move_private`] with the rename passed in, so that a kernel's refusal of
/// it can be tried on any kernel.
#[cfg(feature = "api")]
fn move_private_by(
    from: &Path,
    to: &Path,
    rename: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    match rename(from, to) {
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            write_private(to, &std::fs::read(from)?)?;
            std::fs::remove_file(from)
        }
        moved => moved,
    }
}

/// Create the spool directory `path` and those above it that are missing,
/// for the owner alone (`0700`), and narrow it to `0700` when it exists
/// with more: a spool created by an earlier release took the umask.
///
/// # Errors
///
/// The directory cannot be created, read or narrowed.
#[cfg(feature = "api")]
pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        builder.mode(0o700);
        builder.create(path)?;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    builder.create(path)
}

/// The draw that leaves a delay as it is ([`jittered`]).
#[cfg(feature = "api")]
pub const JITTER_MIDDLE: u32 = 200;

/// `delay` spread by up to a fifth either way, by `draw`, a uniformly random
/// number: members that lost one center together do not all try it again
/// in the same second. The spread is in thousandths, 800 to 1200 of them,
/// so [`JITTER_MIDDLE`] keeps the delay exactly.
#[cfg(feature = "api")]
#[must_use]
pub fn jittered(delay: Duration, draw: u32) -> Duration {
    delay * (800 + draw % 401) / 1000
}

/// The one staged write: created with `mode` when one is given (then the
/// umask is set aside by a `chmod` of the staged file before it is filled).
fn write_staged(path: &Path, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map_or_else(|| "record".into(), |n| n.to_string_lossy().into_owned());
    let staged = path.with_file_name(format!(".{name}.partial"));
    let result = create_staged(&staged, mode)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&staged, path))
        .and_then(|()| crate::capture::atomic::sync_parent_dir(path));
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

/// The staged file, truncated, with `mode` when one is given.
fn create_staged(staged: &Path, mode: Option<u32>) -> std::io::Result<std::fs::File> {
    let Some(mode) = mode else {
        return std::fs::File::create(staged);
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        options.mode(mode);
        let file = options.open(staged)?;
        // A staged file left by a crash keeps its old mode through the open.
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        options.open(staged)
    }
}

/// Sleep for `interval` in short steps. Returns `false` as soon as `stop`
/// says so.
#[cfg(feature = "vcon")]
pub(crate) fn sleep_unless_stopped(interval: Duration, stop: &dyn Fn() -> bool) -> bool {
    let until = Instant::now() + interval;
    while Instant::now() < until {
        if stop() {
            return false;
        }
        std::thread::sleep(STOP_POLL_STEP.min(until.saturating_duration_since(Instant::now())));
    }
    !stop()
}

/// A spool write is durable only once its directory is synced: the rename
/// that publishes it can be lost by a crash until then.
#[cfg(all(test, unix))]
mod dir_sync_tests {
    use super::*;
    use crate::capture::atomic::unreadable::Unreadable;

    type TestError = Box<dyn std::error::Error>;

    /// A spool directory the sync cannot open fails the write, and the
    /// record is at its name all the same (the rename happened).
    #[test]
    fn a_spool_write_whose_directory_cannot_be_synced_fails() -> Result<(), TestError> {
        if !crate::test_prereq::not_root(crate::privilege::is_root()) {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool)?;
        let path = spool.join("00000001.json");
        let result = {
            let _guard = Unreadable::new(&spool)?;
            write_atomically(&path, b"{\"n\":1}")
        };
        let err = match result {
            Ok(()) => return Err("a spool write whose directory was not synced is not done".into()),
            Err(e) => e,
        };
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "the open's error: {err}"
        );
        assert_eq!(
            std::fs::read(&path)?,
            b"{\"n\":1}",
            "the record is at its name"
        );
        let staged: Vec<_> = std::fs::read_dir(&spool)?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".partial"))
            .collect();
        assert!(staged.is_empty(), "no staged file is left: {staged:?}");
        Ok(())
    }

    /// A spool write into a readable directory succeeds and leaves only
    /// the record.
    #[test]
    fn a_spool_write_into_a_readable_directory_succeeds() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("00000002.json");
        write_atomically(&path, b"{}")?;
        assert_eq!(std::fs::read(&path)?, b"{}", "written");
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1, "only the record");
        Ok(())
    }

    /// A refused delivery reaches `failed/` though the kernel refuses the
    /// rename, as it does inside a path sandbox: the file is written there,
    /// private, and removed from the spool. Any other refusal leaves the
    /// file where it was.
    #[cfg(feature = "api")]
    #[test]
    fn a_move_the_kernel_refuses_across_directories_is_a_copy() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let failed = dir.path().join("failed");
        std::fs::create_dir(&failed)?;
        let (from, to) = (dir.path().join("1.json"), failed.join("1.json"));
        std::fs::write(&from, b"{}")?;

        let denied = move_private_by(&from, &to, |_, _| {
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert!(denied.is_err() && from.exists(), "{denied:?}");
        assert!(!to.exists(), "nothing was copied");

        move_private_by(&from, &to, |_, _| {
            Err(std::io::Error::from_raw_os_error(libc::EXDEV))
        })?;
        assert!(!from.exists(), "it no longer waits in the spool");
        assert_eq!(std::fs::read(&to)?, b"{}", "it is in failed/, whole");
        assert_eq!(
            std::fs::metadata(&to)?.permissions().mode() & 0o777,
            0o600,
            "as private as it was"
        );
        Ok(())
    }
}
