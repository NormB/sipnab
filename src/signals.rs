// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Signal handling for sipnab.
//!
//! Installs handlers for SIGINT, SIGTERM and SIGHUP (graceful shutdown) and
//! SIGUSR1 (log/pcap rotation). Uses `libc::sigaction()` with atomic flags for
//! async-signal-safe operation.
//!
//! SIGHUP stops the run the way SIGTERM does, and the process then exits
//! [`HANGUP_EXIT_CODE`] instead of 0. It is not a reload: the secret files
//! and the drop user are read before the privilege drop and the chroot, and a
//! process that has dropped to `nobody` cannot read them again. Exiting
//! non-zero is what makes systemd's `Restart=on-failure` restart the packaged
//! service. An exit by the signal's default action counts as clean to
//! systemd, which left the service stopped with `Result=success` (OPS-5).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The two requests a signal can make, and the rules for reading them.
///
/// The process has one instance, [`FLAGS`], which the handlers write. The
/// type exists so the rules can be tested on an instance no other test
/// shares.
struct SignalFlags {
    /// Set when SIGINT or SIGTERM is received, or on [`request_shutdown`].
    shutdown: AtomicBool,
    /// Set when SIGUSR1 is received (rotation trigger).
    rotate: AtomicBool,
    /// Set when SIGHUP is received: the stop it requests ends in
    /// [`HANGUP_EXIT_CODE`].
    hangup: AtomicBool,
    /// Set by [`request_low_disk_stop`]: why the run stopped, which ends it in
    /// [`LOW_DISK_EXIT_CODE`]. The first reason set is kept.
    low_disk: std::sync::OnceLock<String>,
    /// How many stop signals (SIGINT, SIGTERM, SIGHUP) have arrived. A stop
    /// requested in code is not counted: a signal is what a user sends to
    /// end the hook wait at teardown.
    stops: AtomicU64,
    /// When the stop was first asked for, by a signal or in code, in
    /// milliseconds of [`monotonic_ms`]; 0 before it.
    first_stop_ms: AtomicU64,
    /// Set when a stop signal comes [`REPEAT_WINDOW_MS`] or more after the stop
    /// was first asked for: what the stop still drains is given up.
    insisted: AtomicBool,
}

impl SignalFlags {
    /// Both flags clear.
    const fn new() -> Self {
        SignalFlags {
            shutdown: AtomicBool::new(false),
            rotate: AtomicBool::new(false),
            hangup: AtomicBool::new(false),
            low_disk: std::sync::OnceLock::new(),
            stops: AtomicU64::new(0),
            first_stop_ms: AtomicU64::new(0),
            insisted: AtomicBool::new(false),
        }
    }

    /// Count one stop signal that arrived at `now_ms`. Async-signal-safe:
    /// atomics only.
    fn note_stop_signal(&self, now_ms: u64) {
        self.stops.fetch_add(1, Ordering::SeqCst);
        // 0 means "none yet", so a clock that reads 0 is stored as 1.
        if let Err(first) = self.first_stop_ms.compare_exchange(
            0,
            now_ms.max(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) && now_ms.saturating_sub(first) >= REPEAT_WINDOW_MS
        {
            self.insisted.store(true, Ordering::SeqCst);
        }
    }

    /// Date a stop that no signal asked for, so that the first signal after it
    /// counts as the second request it is.
    fn note_stop_begun(&self, now_ms: u64) {
        let _ = self.first_stop_ms.compare_exchange(
            0,
            now_ms.max(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    /// Whether a second stop signal followed the first.
    fn stop_insisted(&self) -> bool {
        self.insisted.load(Ordering::SeqCst)
    }

    /// Stop signals counted so far.
    fn stop_signal_count(&self) -> u64 {
        self.stops.load(Ordering::SeqCst)
    }

    /// Request the stop a `--min-free-disk` floor asks for: shutdown, ending
    /// in [`LOW_DISK_EXIT_CODE`], with `reason` kept for the end of the run.
    fn request_low_disk_stop(&self, reason: String) {
        let _ = self.low_disk.set(reason);
        self.request_shutdown();
    }

    /// The reason of a low-disk stop, when one was requested.
    fn low_disk_reason(&self) -> Option<&str> {
        self.low_disk.get().map(String::as_str)
    }

    /// Whether shutdown was requested. Reading does not clear it.
    fn shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Request shutdown.
    fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Whether rotation was requested since the last read; clears it.
    fn rotation_requested(&self) -> bool {
        self.rotate.swap(false, Ordering::SeqCst)
    }

    /// Request rotation.
    fn request_rotation(&self) {
        self.rotate.store(true, Ordering::SeqCst);
    }

    /// Request the stop SIGHUP asks for: shutdown, ending in
    /// [`HANGUP_EXIT_CODE`].
    fn request_hangup(&self) {
        self.hangup.store(true, Ordering::SeqCst);
        self.request_shutdown();
    }

    /// The status to exit with when the run would exit `code`: a run that
    /// would succeed exits [`LOW_DISK_EXIT_CODE`] after a low-disk stop, else
    /// [`HANGUP_EXIT_CODE`] after SIGHUP, and any other code is kept, since it
    /// already says the run failed.
    fn exit_code(&self, code: i32) -> i32 {
        if code == 0 && self.low_disk.get().is_some() {
            LOW_DISK_EXIT_CODE
        } else if code == 0 && self.hangup.load(Ordering::SeqCst) {
            HANGUP_EXIT_CODE
        } else {
            code
        }
    }
}

/// The exit status of a run stopped by SIGHUP: 128 + 1, the status a shell
/// reports for a process the signal ended. Not 0, so a supervisor that
/// restarts on failure restarts it.
pub const HANGUP_EXIT_CODE: i32 = 128 + libc::SIGHUP;

/// The exit status of a run stopped because free disk space under one of its
/// outputs fell below `--min-free-disk` (see [`crate::disk_floor`]). A code of
/// its own, so a supervisor can be told not to restart into the same full
/// disk (`RestartPreventExitStatus=4` in the packaged systemd unit).
pub const LOW_DISK_EXIT_CODE: i32 = 4;

/// How soon after the first stop signal another one still belongs to it, in
/// milliseconds. `timeout(1)` signals its child and then the child's process
/// group, so the child gets the same stop twice within microseconds.
const REPEAT_WINDOW_MS: u64 = 200;

/// The monotonic clock in milliseconds. `clock_gettime` is
/// async-signal-safe (POSIX.1-2008 section 2.4.3), so a handler may call it.
fn monotonic_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec the call fills in; on failure it stays
    // zero, which reads as "the same moment as the first signal". On libc:
    // the first `clock_gettime` of rustix looks the vDSO up, which can read a
    // file, allocate and panic, and none of that may happen in a handler.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

/// Request the stop a `--min-free-disk` floor asks for: the stop SIGTERM
/// requests, ending in [`LOW_DISK_EXIT_CODE`]. `reason` is printed on stderr
/// as the process exits ([`low_disk_reason`]).
pub fn request_low_disk_stop(reason: String) {
    note_stop_begun();
    FLAGS.request_low_disk_stop(reason);
}

/// The reason a `--min-free-disk` floor stopped the run, when it did.
#[must_use]
pub fn low_disk_reason() -> Option<&'static str> {
    FLAGS.low_disk_reason()
}

/// The process's flags, written by the signal handlers.
static FLAGS: SignalFlags = SignalFlags::new();

/// Returns `true` if a shutdown signal (SIGINT/SIGTERM) has been received.
pub fn shutdown_requested() -> bool {
    FLAGS.shutdown_requested()
}

/// Programmatically request a shutdown (e.g., when the TUI exits).
///
/// Sets the same flag as the SIGINT/SIGTERM handler so all threads
/// that check `shutdown_requested` will see it.
pub fn request_shutdown() {
    note_stop_begun();
    FLAGS.request_shutdown();
}

/// Request the stop SIGHUP requests: shutdown, ending in
/// [`HANGUP_EXIT_CODE`].
///
/// For a hang-up the process learns of without the signal: the TUI calls it
/// when its terminal reports that it has gone, which a process whose
/// terminal is not its controlling terminal sees with no SIGHUP at all.
pub fn request_hangup() {
    note_stop_begun();
    FLAGS.request_hangup();
}

/// The status the process exits with when the run would exit `code`.
///
/// Every exit of a run goes through this, through
/// `capture::archive::release_run_and_exit` or the end of `main`: a run that
/// would exit 0 exits [`LOW_DISK_EXIT_CODE`] after a low-disk stop, and
/// [`HANGUP_EXIT_CODE`] after SIGHUP.
#[must_use]
pub fn exit_code(code: i32) -> i32 {
    FLAGS.exit_code(code)
}

/// Returns `true` if a rotation signal (SIGUSR1) has been received,
/// and atomically resets the flag to `false`.
pub fn rotation_requested() -> bool {
    FLAGS.rotation_requested()
}

/// Install signal handlers for SIGINT, SIGTERM, SIGHUP and SIGUSR1.
///
/// - SIGINT / SIGTERM: sets the shutdown flag for graceful exit.
/// - SIGHUP: the same stop, then exit [`HANGUP_EXIT_CODE`].
/// - SIGUSR1: sets the rotation flag for log/pcap rotation.
///
/// # Safety
///
/// Uses `libc::sigaction()` which is safe to call from a single-threaded
/// context during initialization. The handlers use only atomic operations and
/// `clock_gettime`, both safe in a handler.
pub fn install_handlers() {
    // SAFETY: sigaction() is called once during single-threaded initialization before
    // any threads are spawned. The handlers use only atomic operations and
    // `clock_gettime`, both safe in a handler (POSIX.1-2008 §2.4.3). On libc: a
    // handler has no safe form, because the compiler cannot check what it calls.
    unsafe {
        let mut sa_shutdown: libc::sigaction = std::mem::zeroed();
        sa_shutdown.sa_sigaction = shutdown_handler as *const () as usize;
        sa_shutdown.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa_shutdown.sa_mask);
        libc::sigaction(libc::SIGINT, &sa_shutdown, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa_shutdown, std::ptr::null_mut());

        let mut sa_rotate: libc::sigaction = std::mem::zeroed();
        sa_rotate.sa_sigaction = rotate_handler as *const () as usize;
        sa_rotate.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa_rotate.sa_mask);
        libc::sigaction(libc::SIGUSR1, &sa_rotate, std::ptr::null_mut());

        let mut sa_hangup: libc::sigaction = std::mem::zeroed();
        sa_hangup.sa_sigaction = hangup_handler as *const () as usize;
        sa_hangup.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa_hangup.sa_mask);
        libc::sigaction(libc::SIGHUP, &sa_hangup, std::ptr::null_mut());
    }
    tracing::debug!("Signal handlers installed (SIGINT, SIGTERM, SIGHUP, SIGUSR1)");
}

/// Stop signals (SIGINT, SIGTERM, SIGHUP) received so far. The hook wait at
/// teardown ([`crate::output::event_exec`]) ends when this rises.
#[must_use]
pub fn stop_signal_count() -> u64 {
    FLAGS.stop_signal_count()
}

/// Say that a stop began that no signal asked for: `--duration`,
/// `--autostop`, or one of the requests above. A signal during its drain then
/// ends it, as a second signal does.
pub(crate) fn note_stop_begun() {
    FLAGS.note_stop_begun(monotonic_ms());
}

/// Whether a stop signal came 200 ms or more after the stop was first asked
/// for. The first stop drains what was already captured; this gives that up.
#[must_use]
pub fn stop_insisted() -> bool {
    FLAGS.stop_insisted()
}

/// Signal handler for SIGINT and SIGTERM.
extern "C" fn shutdown_handler(_sig: libc::c_int) {
    FLAGS.note_stop_signal(monotonic_ms());
    FLAGS.request_shutdown();
}

/// Signal handler for SIGHUP.
extern "C" fn hangup_handler(_sig: libc::c_int) {
    FLAGS.note_stop_signal(monotonic_ms());
    FLAGS.request_hangup();
}

/// Signal handler for SIGUSR1.
extern "C" fn rotate_handler(_sig: libc::c_int) {
    FLAGS.request_rotation();
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each test reads its own `SignalFlags`. The process-wide instance is
    // shared by every test in this binary, and the test harness runs tests in
    // parallel: one test resetting it while another expected it set made both
    // fail intermittently.

    #[test]
    fn a_second_stop_signal_after_the_window_insists() {
        let flags = SignalFlags::new();
        flags.note_stop_signal(5_000);
        assert!(!flags.stop_insisted(), "one signal asks for a drained stop");
        flags.note_stop_signal(5_000 + REPEAT_WINDOW_MS);
        assert!(flags.stop_insisted(), "the second asks for a stop at once");
    }

    #[test]
    fn the_same_stop_delivered_twice_does_not_insist() {
        // timeout(1) signals its child, then the child's process group.
        let flags = SignalFlags::new();
        flags.note_stop_signal(5_000);
        flags.note_stop_signal(5_000);
        flags.note_stop_signal(5_000 + REPEAT_WINDOW_MS - 1);
        assert!(!flags.stop_insisted(), "one stop, delivered three times");
        assert_eq!(flags.stop_signal_count(), 3, "each one is still counted");
        flags.note_stop_signal(5_000 + REPEAT_WINDOW_MS);
        assert!(
            flags.stop_insisted(),
            "measured from the first, not the last"
        );
    }

    #[test]
    fn the_first_signal_after_a_stop_begun_in_code_insists() {
        // `--duration` ran out, or the TUI quit, and the user presses Ctrl-C.
        let flags = SignalFlags::new();
        flags.note_stop_begun(5_000);
        flags.note_stop_begun(5_900);
        assert!(!flags.stop_insisted(), "no signal, nothing given up");
        flags.note_stop_signal(5_000 + REPEAT_WINDOW_MS);
        assert!(flags.stop_insisted(), "dated from the first request");
        assert_eq!(flags.stop_signal_count(), 1, "only the signal is counted");
    }

    #[test]
    fn a_stop_signal_at_clock_zero_is_still_the_first() {
        let flags = SignalFlags::new();
        flags.note_stop_signal(0);
        flags.note_stop_signal(REPEAT_WINDOW_MS + 1);
        assert!(flags.stop_insisted(), "a first signal at 0 still counts");
    }

    #[test]
    fn edge_no_stop_signal_is_counted_before_any_arrives() {
        let flags = SignalFlags::new();
        assert_eq!(flags.stop_signal_count(), 0, "a fresh count is zero");
    }

    #[test]
    fn success_each_stop_signal_is_counted() {
        let flags = SignalFlags::new();
        flags.note_stop_signal(1);
        flags.note_stop_signal(1);
        assert_eq!(flags.stop_signal_count(), 2, "two signals, two counted");
    }

    #[test]
    fn failure_a_stop_requested_in_code_is_not_a_signal() {
        let flags = SignalFlags::new();
        flags.request_shutdown();
        flags.request_hangup();
        assert_eq!(
            flags.stop_signal_count(),
            0,
            "only a signal ends the hook wait, not a stop the run asked for"
        );
    }

    /// Both flags read `false` before any signal.
    #[test]
    fn default_flags_are_false() {
        let flags = SignalFlags::new();
        assert!(!flags.shutdown_requested());
        assert!(!flags.rotation_requested());
    }

    /// A shutdown request is observable and, unlike rotation, stays set
    /// after it is read.
    #[test]
    fn shutdown_flag_set_and_read() {
        let flags = SignalFlags::new();
        flags.request_shutdown();
        assert!(flags.shutdown_requested());
        assert!(flags.shutdown_requested(), "a read must not clear shutdown");
    }

    /// The rotation flag is read-once: the first read after a signal returns
    /// `true` and clears it; the next returns `false`.
    #[test]
    fn rotation_flag_resets_on_read() {
        let flags = SignalFlags::new();
        flags.request_rotation();
        assert!(flags.rotation_requested());
        assert!(!flags.rotation_requested());
    }

    /// A hangup requests the same shutdown SIGTERM does, and turns a
    /// successful exit into 129; a failing exit keeps its own code.
    #[test]
    fn a_hangup_stops_the_run_and_exits_129() {
        let flags = SignalFlags::new();
        assert_eq!(flags.exit_code(0), 0, "no signal: the run's own code");
        flags.request_hangup();
        assert!(flags.shutdown_requested(), "a hangup requests shutdown");
        assert!(!flags.rotation_requested(), "a hangup is not a rotation");
        assert_eq!(
            flags.exit_code(0),
            129,
            "a successful run hung up exits 128 + 1"
        );
        assert_eq!(flags.exit_code(2), 2, "a failure keeps its own code");
    }

    /// SIGTERM's stop exits with the run's own code.
    #[test]
    fn a_plain_shutdown_keeps_the_exit_code() {
        let flags = SignalFlags::new();
        flags.request_shutdown();
        assert_eq!(
            flags.exit_code(0),
            0,
            "SIGTERM ends a successful run with 0"
        );
    }

    /// A low-disk stop requests the same shutdown SIGTERM does, keeps its
    /// reason, and turns a successful exit into 4.
    #[test]
    fn s_a_low_disk_stop_requests_shutdown_and_exits_4() {
        let flags = SignalFlags::new();
        assert_eq!(flags.low_disk_reason(), None, "no stop: no reason");
        flags.request_low_disk_stop("disk full".to_string());
        assert!(
            flags.shutdown_requested(),
            "a low-disk stop requests shutdown"
        );
        assert_eq!(
            flags.low_disk_reason(),
            Some("disk full"),
            "the reason is kept"
        );
        assert_eq!(
            flags.exit_code(0),
            4,
            "a successful run stopped for disk exits 4"
        );
        assert_eq!(LOW_DISK_EXIT_CODE, 4, "the documented code");
    }

    /// A run that failed for its own reason keeps that code after a low-disk
    /// stop: 1 says more than 4 does.
    #[test]
    fn f_a_failed_run_keeps_its_code_after_a_low_disk_stop() {
        let flags = SignalFlags::new();
        flags.request_low_disk_stop("disk full".to_string());
        assert_eq!(flags.exit_code(1), 1, "a failure keeps its own code");
        assert_eq!(flags.exit_code(2), 2, "a usage failure too");
    }

    /// A low-disk stop and a hangup in one run exit 4: the disk is the reason
    /// a restart would not help. The first reason is the one kept.
    #[test]
    fn e_a_low_disk_stop_wins_over_a_hangup_and_keeps_its_first_reason() {
        let flags = SignalFlags::new();
        flags.request_hangup();
        flags.request_low_disk_stop("first".to_string());
        flags.request_low_disk_stop("second".to_string());
        assert_eq!(flags.exit_code(0), 4, "low disk, not 129");
        assert_eq!(flags.low_disk_reason(), Some("first"), "the first reason");
    }

    /// The two flags are independent: rotation does not request shutdown,
    /// and shutdown does not request rotation.
    #[test]
    fn the_flags_do_not_set_each_other() {
        let rotate = SignalFlags::new();
        rotate.request_rotation();
        assert!(!rotate.shutdown_requested());
        let stop = SignalFlags::new();
        stop.request_shutdown();
        assert!(!stop.rotation_requested());
    }
}
