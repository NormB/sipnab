// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Event exec hooks for triggering external commands.
//!
//! Fires shell commands when dialog state changes or RTP quality degrades
//! below a threshold. SIP data is passed via environment variables (never
//! interpolated into the command string) to prevent command injection.
//! Supports rate limiting and non-blocking execution with queue depth caps.

use std::process::ExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{info, warn};

use crate::rtp::quality;
use crate::rtp::stream::RtpStream;
use crate::security::alerting::TumblingWindow;
use crate::security::hook_env::HookEnv;
use crate::sip::dialog::SipDialog;

/// Shipped ceiling on pending child processes before events are dropped.
/// Reachable as `[limits] exec_queue_depth`.
pub const DEFAULT_QUEUE_DEPTH: usize = 100;

/// Engine for executing external commands on SIP/RTP events.
///
/// Supports two event types:
/// - Dialog events: fired when a dialog changes state.
/// - Quality events: fired when an RTP stream's estimated MOS drops below
///   a threshold.
///
/// SIP data is passed to commands via `SIPNAB_*` environment variables
/// (e.g., `$SIPNAB_CALL_ID`, `$SIPNAB_FROM`). For backwards compatibility,
/// `%variable` placeholders in command templates are rewritten to
/// `$SIPNAB_VARIABLE` references. Values are never interpolated into the
/// shell command string.
pub struct EventExecEngine {
    /// Command template for dialog events. `None` disables dialog hooks.
    /// Stored as `Arc<str>` so cloning for the child process is cheap (pointer bump).
    on_dialog_cmd: Option<Arc<str>>,
    /// Command template for quality events. `None` disables quality hooks.
    /// Stored as `Arc<str>` so cloning for the child process is cheap (pointer bump).
    on_quality_cmd: Option<Arc<str>>,
    /// MOS threshold below which quality events fire.
    quality_threshold: f64,
    /// Maximum command executions per second (0 = unlimited).
    ///
    /// The window itself lives in [`TumblingWindow`], shared with the
    /// `--alert-exec` path in [`crate::security::alerting`] so the two
    /// process-spawning surfaces cannot drift apart. This one runs on the wall
    /// clock; alerting runs on capture time. Same rule, different clock.
    rate_window: TumblingWindow<Instant>,
    /// Live children this engine may hold before it starts dropping events.
    ///
    /// A second ceiling above the rate limit, and the binding one whenever a
    /// hook outlives the one-second rate window: the slot is still occupied
    /// when the next second's budget arrives, so a slow hook on a busy trunk
    /// meets this rather than `rate_window`.
    queue_depth: usize,
    /// Tracked child processes for reaping, each with the command that
    /// produced it so a failure can say which command failed.
    children: Vec<TrackedChild>,
    /// What the hook commands actually did. See [`ExecOutcomeCounts`].
    outcomes: ExecOutcomeCounts,
    /// Hook invocations decided but not yet handed to the OS.
    ///
    /// The batch receive loop reads a dialog or a stream to build one of
    /// these, and reading either requires the store write locks. `fork`/`exec`
    /// costs hundreds of microseconds against a per-packet budget of hundreds
    /// of nanoseconds, so running it under those locks stalls every reader of
    /// both stores for the whole of it. [`Self::queue_dialog_event`] and
    /// [`Self::queue_quality_event`] therefore park the fully-serialized
    /// request here and [`Self::dispatch_pending`] spawns it once the guards
    /// have dropped.
    ///
    /// The vector is reused rather than reallocated, so a run that fires a
    /// hook on every packet still allocates the queue once.
    pending: Vec<ExecRequest>,
    /// How long teardown waits for hook commands still running.
    /// [`HOOK_TEARDOWN_GRACE`] outside the unit tests.
    teardown_grace: Duration,
    /// The variables a hook command starts with, before the event's own.
    hook_env: HookEnv,
}

/// One hook invocation, fully serialized: the command template plus the
/// `SIPNAB_*` pairs, owning every byte and borrowing nothing.
///
/// Owning every byte is the point. The values are read out of a dialog or an
/// RTP stream, which the batch loop can only reach while it holds both store
/// write locks — a request that still *borrowed* the store would pin the very
/// guard the spawn is trying to escape, and the `fork`/`exec` would stay
/// inside the critical section.
///
/// Private: it is the engine's own parking format, never something a caller
/// builds or inspects.
struct ExecRequest {
    /// Shell command template, run via `sh -c`. An `Arc<str>` clone of the
    /// engine's stored template, so queueing one costs a pointer bump rather
    /// than a string copy.
    cmd: Arc<str>,
    /// `SIPNAB_*` name/value pairs to set on the child. The names are string
    /// literals, so only the values are owned.
    env: Vec<(&'static str, String)>,
}

/// A spawned hook command, kept alongside the template that produced it.
///
/// The template is what an operator has to be told when a hook fails —
/// "a command exited 7" is not actionable, "`nft add element … ` exited 7" is.
/// It is an `Arc<str>` clone of the engine's stored template, so tracking it
/// costs a pointer bump per spawn, not a string copy.
struct TrackedChild {
    /// The running (or finished) `sh -c` child.
    child: std::process::Child,
    /// The command template it was spawned with.
    cmd: Arc<str>,
}

/// What the configured `--on-dialog` / `--on-quality` hooks actually did.
///
/// This is the *ledger*, in the shape the `--alert-exec` path already uses
/// (see [`crate::security::alerting::AlertEngine::exec_drops`]): every command
/// the engine decided about is counted here, so a run can state how many hooks
/// ran, how many worked, how many failed and how many never ran at all.
///
/// The defect this type exists to close is that a hook's exit status was
/// matched with a wildcard and discarded. These hooks are an automated-response
/// path — an operator wires one to a firewall command — and a failing hook that
/// logs nothing is indistinguishable from a hook that was never needed. Silence
/// there is a false assurance, not a missing nicety.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecOutcomeCounts {
    /// Commands successfully handed to the OS.
    pub spawned: u64,
    /// Spawned commands observed to exit zero.
    pub succeeded: u64,
    /// Spawned commands observed to exit non-zero or die on a signal.
    pub failed: u64,
    /// Spawned commands whose status check errored, so their exit status can
    /// never be known. Counted apart from `failed` because "it went wrong" and
    /// "we cannot say" are different answers.
    pub unknown: u64,
    /// Commands that could not be spawned at all.
    pub spawn_failed: u64,
    /// Events whose command was not run because the per-second budget was
    /// already spent.
    pub rate_limited: u64,
    /// Events whose command was not run because the configured queue depth of
    /// children was still pending.
    pub queue_full: u64,
}

impl ExecOutcomeCounts {
    /// Spawned commands whose exit status has been booked.
    pub fn settled(&self) -> u64 {
        self.succeeded
            .saturating_add(self.failed)
            .saturating_add(self.unknown)
    }

    /// Spawned commands still running when the count was taken.
    ///
    /// Teardown waits for these for at most `HOOK_TEARDOWN_GRACE` — a hook
    /// that hangs must not hold up the process longer — so a nonzero value at
    /// teardown means exactly that: sipnab cannot say whether those commands
    /// worked.
    pub fn unfinished(&self) -> u64 {
        self.spawned.saturating_sub(self.settled())
    }

    /// Events whose command never ran, for any reason.
    pub fn suppressed(&self) -> u64 {
        self.rate_limited
            .saturating_add(self.queue_full)
            .saturating_add(self.spawn_failed)
    }

    /// Whether anything went wrong: a command failed, a status was unknowable,
    /// or an event's command never ran.
    pub fn any_trouble(&self) -> bool {
        self.failed > 0 || self.unknown > 0 || self.suppressed() > 0
    }

    /// Book one observed exit, warning about failures.
    ///
    /// Warning on every failure would make the log the flood it is reporting —
    /// a hook broken at 100 events/sec would emit 100 warn lines a second — and
    /// warning once would hide the scale. Each order of magnitude names the
    /// command and its exit status; the exact totals are stated at teardown.
    fn record_exit(&mut self, status: ExitStatus, cmd: &str) {
        if status.success() {
            self.succeeded = self.succeeded.saturating_add(1);
            return;
        }
        self.failed = self.failed.saturating_add(1);
        if is_order_of_magnitude(self.failed) {
            warn!(
                exit_status = %status,
                command = cmd,
                failed_total = self.failed,
                "Event exec command failed ({status}): `{cmd}`. It is reported, \
                 not retried, and the capture is unaffected — but whatever this \
                 command was supposed to do did NOT happen. {} hook command(s) \
                 have failed so far.",
                self.failed
            );
        }
    }

    /// Book one command whose exit status can never be known.
    fn record_unknown(&mut self, cmd: &str) {
        self.unknown = self.unknown.saturating_add(1);
        if is_order_of_magnitude(self.unknown) {
            warn!(
                command = cmd,
                unknown_total = self.unknown,
                "Error checking event exec command `{cmd}`; killing to reap it. \
                 Its exit status is unknowable, so sipnab cannot say whether it \
                 did what it was asked. {} so far.",
                self.unknown
            );
        }
    }
}

/// Whether `n` is an exact power of ten (1, 10, 100, …).
///
/// Deliberately a duplicate of the identically-named helper in
/// [`crate::security::alerting`], which is private to that module: the two
/// process-spawning surfaces escalate their reporting the same way, and a
/// three-line predicate is a smaller cost than widening that module's surface.
fn is_order_of_magnitude(n: u64) -> bool {
    n > 0 && 10u64.checked_pow(n.ilog10()) == Some(n)
}

/// What to do with a tracked child after a `try_wait` status check.
enum ReapAction {
    /// Still running — keep tracking it.
    Keep,
    /// Exited, and this is the status it exited with. Carrying the status is
    /// the whole point: it used to be matched with a wildcard and dropped, so
    /// a hook that failed and a hook that worked were indistinguishable.
    Exited(ExitStatus),
    /// The status check errored — kill and wait before dropping so the child
    /// is reaped rather than leaked as a zombie.
    Cleanup,
}

/// Decide a child's disposition from its `try_wait` result. Pure, so the
/// error-path decision is testable without forcing an OS-level `try_wait`
/// failure.
fn reap_action(status: &std::io::Result<Option<ExitStatus>>) -> ReapAction {
    match status {
        Ok(Some(status)) => ReapAction::Exited(*status),
        Ok(None) => ReapAction::Keep,
        Err(_) => ReapAction::Cleanup,
    }
}

/// Longest a run's teardown waits for hook commands that are still running.
///
/// Thirty seconds is the budget the shipped docs give a webhook hook
/// (`curl -m 30`, docs/cli-reference.md). A command still running after it is
/// neither killed nor waited for: it keeps running after sipnab exits, and the
/// teardown totals count it as still running. The wait costs nothing when no
/// hook is running, and a trivial hook took at most 21.29 ms in 500 runs at a
/// load of 33.76 on 14 cores (2026-11-27).
pub(crate) const HOOK_TEARDOWN_GRACE: Duration = Duration::from_secs(30);

/// How long the teardown wait runs before it says, on stderr, that it is
/// waiting. A run whose hooks finish sooner prints nothing.
pub(crate) const HOOK_WAIT_NOTICE_AFTER: Duration = Duration::from_secs(1);

/// What the teardown wait reads and does. The live form is [`LiveWait`];
/// the tests drive the loop with a fake clock.
pub(crate) trait SettleIo {
    /// The current time.
    fn now(&mut self) -> Instant;
    /// Pause between two reaps.
    fn pause(&mut self);
    /// Whether a stop signal arrived during a teardown wait of this run.
    fn stop_requested(&mut self) -> bool;
    /// Say, once, that the wait goes on for `running` commands.
    fn notice(&mut self, running: usize);
    /// Reap finished commands; how many are still running.
    fn reap(&mut self) -> usize;
}

/// Reap until no command is running, `grace` has passed, or a stop signal
/// arrives; after `notice_after`, give one notice while commands still run.
pub(crate) fn settle_children(io: &mut impl SettleIo, grace: Duration, notice_after: Duration) {
    let start = io.now();
    let deadline = start + grace;
    let mut noticed = false;
    loop {
        let running = io.reap();
        if running == 0 || io.stop_requested() {
            return;
        }
        let now = io.now();
        if now >= deadline {
            return;
        }
        if !noticed && now >= start + notice_after {
            io.notice(running);
            noticed = true;
        }
        io.pause();
    }
}

/// The line the teardown wait prints on stderr after
/// [`HOOK_WAIT_NOTICE_AFTER`].
pub(crate) fn hook_wait_notice(running: usize, grace: Duration) -> String {
    let noun = if running == 1 { "command" } else { "commands" };
    format!(
        "sipnab: waiting up to {} s for {running} hook {noun} to finish; \
         press Ctrl-C again to exit now",
        grace.as_secs()
    )
}

/// Whether a stop signal (SIGINT, SIGTERM, SIGHUP) arrived after the first
/// teardown wait of this process began. One baseline for the process, so a
/// signal that ends one engine's wait also ends every later one.
fn stop_signal_since_first_wait() -> bool {
    #[cfg(not(target_arch = "wasm32"))]
    {
        static BASELINE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        stop_since_baseline(&BASELINE, crate::signals::stop_signal_count())
    }
    #[cfg(target_arch = "wasm32")]
    {
        false
    }
}

/// Whether `count` stop signals is more than `baseline` holds, setting the
/// baseline to `count` on the first call. Pure, so the rule is testable
/// without sending this process a signal.
fn stop_since_baseline(baseline: &std::sync::OnceLock<u64>, count: u64) -> bool {
    count > *baseline.get_or_init(|| count)
}

/// The live [`SettleIo`]: the wall clock, a 5 ms pause, the process's stop
/// signals, a notice on stderr, and `reap` for the engine's children.
pub(crate) struct LiveWait<R: FnMut() -> usize> {
    /// Reaps the engine's children and returns how many still run.
    pub(crate) reap: R,
}

impl<R: FnMut() -> usize> SettleIo for LiveWait<R> {
    fn now(&mut self) -> Instant {
        Instant::now()
    }
    fn pause(&mut self) {
        std::thread::sleep(Duration::from_millis(5));
    }
    fn stop_requested(&mut self) -> bool {
        stop_signal_since_first_wait()
    }
    fn notice(&mut self, running: usize) {
        stderr_line!("{}", hook_wait_notice(running, HOOK_TEARDOWN_GRACE));
    }
    fn reap(&mut self) -> usize {
        (self.reap)()
    }
}

impl EventExecEngine {
    /// Create a new event exec engine.
    ///
    /// # Arguments
    ///
    /// * `on_dialog_cmd` — Command template for dialog events (e.g.,
    ///   `"curl -X POST http://hook/dialog --data \"$SIPNAB_JSON\""`)
    /// * `on_quality_cmd` — Command template for quality events
    /// * `rate_limit` — Maximum executions per second (0 = unlimited)
    /// * `quality_threshold` — MOS score below which quality events fire
    /// * `queue_depth` — Live children allowed before events are dropped
    ///
    /// `queue_depth` is a constructor argument rather than a setter because it
    /// is the ceiling a slow hook actually meets, and a setter is the shape
    /// that goes missing at the one call site that matters.
    ///
    /// Legacy `%variable` placeholders in both templates are rewritten to
    /// `$SIPNAB_*` references at construction time.
    pub fn new(
        on_dialog_cmd: Option<String>,
        on_quality_cmd: Option<String>,
        rate_limit: u32,
        quality_threshold: f64,
        queue_depth: usize,
    ) -> Self {
        Self {
            on_dialog_cmd: on_dialog_cmd.map(|c| Arc::from(migrate_template_vars(&c))),
            on_quality_cmd: on_quality_cmd.map(|c| Arc::from(migrate_template_vars(&c))),
            quality_threshold,
            rate_window: TumblingWindow::new(rate_limit, 1),
            queue_depth,
            children: Vec::new(),
            outcomes: ExecOutcomeCounts::default(),
            pending: Vec::new(),
            teardown_grace: HOOK_TEARDOWN_GRACE,
            hook_env: HookEnv::from_process(&[]),
        }
    }

    /// Start every hook command with `hook_env` instead of the variables
    /// [`Self::new`] kept (the shipped list, with nothing passed by name).
    #[must_use]
    pub fn with_hook_env(mut self, hook_env: HookEnv) -> Self {
        self.hook_env = hook_env;
        self
    }

    /// The teardown sweep: reaps hook commands until all have exited or
    /// `teardown_grace` has passed, and books their outcomes.
    fn settle_for_teardown(&mut self) {
        let grace = self.teardown_grace;
        let mut wait = LiveWait {
            reap: || {
                self.reap_children();
                self.children.len()
            },
        };
        settle_children(&mut wait, grace, HOOK_WAIT_NOTICE_AFTER);
    }

    /// What the hook commands have done so far: spawns, exit outcomes, and
    /// events whose command never ran.
    ///
    /// This is the reachable form of a hook's exit status. Statuses observed
    /// since the last reap are already booked here; a command that has exited
    /// but not yet been reaped still counts as [`ExecOutcomeCounts::unfinished`].
    pub fn outcomes(&self) -> ExecOutcomeCounts {
        self.outcomes
    }

    /// Fire a dialog event, passing SIP data via environment variables.
    ///
    /// Environment variables set on the child process:
    /// - `SIPNAB_JSON` — Full dialog JSON
    /// - `SIPNAB_CALL_ID` — The dialog's Call-ID
    /// - `SIPNAB_FROM` — From user
    /// - `SIPNAB_TO` — To user
    /// - `SIPNAB_STATE` — Dialog state (e.g., "Completed")
    /// - `SIPNAB_METHOD` — Initial method (e.g., "INVITE")
    ///
    /// No-op when no `--on-dialog` command is configured or the rate limit is
    /// exceeded; a rate-limited event is counted in [`Self::outcomes`] rather
    /// than dropped without trace.
    ///
    /// # Side effects
    ///
    /// Spawns a `sh -c` child process running the configured command (see
    /// `spawn_command`); reaps finished children and mutates the
    /// rate-limit counters.
    ///
    /// Callers holding a lock the child's runtime would block must use
    /// [`Self::queue_dialog_event`] plus [`Self::dispatch_pending`] instead;
    /// this method is that pair back to back, so the two can never drift.
    pub fn fire_dialog_event(&mut self, dialog: &SipDialog) {
        self.queue_dialog_event(dialog);
        self.dispatch_pending();
    }

    /// Decide a dialog event and park its command, spawning nothing.
    ///
    /// Everything [`Self::fire_dialog_event`] does *except* the `fork`/`exec`:
    /// the configured-command check, the rate-limit decision (and its
    /// `rate_limited` booking), the JSON render and the env-pair build all
    /// happen here, in the caller's critical section, because they all read
    /// the dialog. Only the syscall is deferred.
    ///
    /// # Side effects
    ///
    /// Mutates the rate-limit window and the outcome ledger, and pushes at
    /// most one request onto the pending queue. Every queued request must
    /// reach [`Self::dispatch_pending`] before the engine is dropped, or its
    /// command never runs at all.
    pub fn queue_dialog_event(&mut self, dialog: &SipDialog) {
        let cmd = match self.on_dialog_cmd {
            Some(ref cmd) => cmd.clone(),
            None => return,
        };

        if !self.check_rate_limit() {
            self.outcomes.rate_limited = self.outcomes.rate_limited.saturating_add(1);
            return;
        }

        // Build the JSON for SIPNAB_JSON env var
        // No streams are passed here, so there is nothing for a path delay to
        // score: the record this builds carries the dialog and its diagnosis.
        // `unknown` says that at the call site rather than leaving a reader to
        // work out why a store was not consulted.
        let json = super::json::dialog_to_json(
            dialog,
            &[],
            &crate::rtp::diagnosis::MediaDiagnosis::default(),
            crate::rtp::quality::MosDelay::unknown(),
        );

        let env: Vec<(&'static str, String)> = vec![
            ("SIPNAB_CALL_ID", dialog.sip_call_id().to_owned()),
            (
                "SIPNAB_FROM",
                dialog.from_user.as_deref().unwrap_or("").to_string(),
            ),
            (
                "SIPNAB_TO",
                dialog.to_user.as_deref().unwrap_or("").to_string(),
            ),
            ("SIPNAB_STATE", dialog.state().to_string()),
            ("SIPNAB_METHOD", dialog.method.to_string()),
            ("SIPNAB_JSON", json),
        ];

        self.pending.push(ExecRequest { cmd, env });
    }

    /// Whether a quality-event command is configured. The per-RTP-packet hot path
    /// guards on this so that, with no `--on-quality` (every batch benchmark, most
    /// live runs), it skips rebuilding the `StreamKey` and the second stream-store
    /// lookup — `fire_quality_event` no-ops anyway. Observationally identical.
    pub fn quality_events_enabled(&self) -> bool {
        self.on_quality_cmd.is_some()
    }

    /// Fire a quality event if the stream's estimated MOS is below threshold.
    ///
    /// Environment variables set on the child process:
    /// - `SIPNAB_STREAM_JSON` — Full stream JSON
    /// - `SIPNAB_SSRC` — Stream SSRC in hex
    /// - `SIPNAB_MOS` — Estimated MOS score
    /// - `SIPNAB_JITTER` — Current jitter in ms
    /// - `SIPNAB_LOSS` — Loss percentage
    ///
    /// No-op when no `--on-quality` command is configured, the stream's
    /// estimated MOS is at or above the threshold, or the rate limit is
    /// exceeded; a rate-limited event is counted in [`Self::outcomes`].
    ///
    /// # Side effects
    ///
    /// Spawns a `sh -c` child process running the configured command (see
    /// `spawn_command`); reaps finished children and mutates the
    /// rate-limit counters.
    ///
    /// Callers holding a lock the child's runtime would block must use
    /// [`Self::queue_quality_event`] plus [`Self::dispatch_pending`] instead;
    /// this method is that pair back to back, so the two can never drift.
    pub fn fire_quality_event(&mut self, stream: &RtpStream, delay: quality::MosDelay<'_>) {
        self.queue_quality_event(stream, delay);
        self.dispatch_pending();
    }

    /// Decide a quality event and park its command, spawning nothing.
    ///
    /// The deferring twin of [`Self::fire_quality_event`], for the same reason
    /// [`Self::queue_dialog_event`] exists: the MOS estimate and the JSON
    /// render read the stream and so need the caller's lock, while the
    /// `fork`/`exec` needs nothing but the request.
    ///
    /// # Side effects
    ///
    /// Mutates the rate-limit window and the outcome ledger, and pushes at
    /// most one request onto the pending queue. Every queued request must
    /// reach [`Self::dispatch_pending`] before the engine is dropped, or its
    /// command never runs at all.
    pub fn queue_quality_event(&mut self, stream: &RtpStream, delay: quality::MosDelay<'_>) {
        let cmd = match self.on_quality_cmd {
            Some(ref cmd) => cmd.clone(),
            None => return,
        };

        // Estimate MOS via the canonical E-model, on the delay the capture's
        // own RTCP supports. `--on-quality` fires against a threshold an
        // operator typed after reading a MOS elsewhere in the tool; scoring the
        // trigger on a guessed 100 ms path meant the alert and the display
        // disagreed about whether the call had crossed it.
        let mos = delay.score(stream);
        if mos >= self.quality_threshold {
            return;
        }

        if !self.check_rate_limit() {
            self.outcomes.rate_limited = self.outcomes.rate_limited.saturating_add(1);
            return;
        }

        let stream_json = super::json::stream_to_json(stream, delay);

        let env: Vec<(&'static str, String)> = vec![
            ("SIPNAB_STREAM_JSON", stream_json),
            ("SIPNAB_SSRC", format!("0x{:08x}", stream.key.ssrc)),
            ("SIPNAB_MOS", format!("{mos:.2}")),
            ("SIPNAB_JITTER", format!("{:.1}", stream.jitter)),
            ("SIPNAB_LOSS", format!("{:.1}", stream.loss_percent())),
        ];

        self.pending.push(ExecRequest { cmd, env });
    }

    /// Spawn every queued request, oldest first, and empty the queue.
    ///
    /// Called once the caller's locks have dropped. This is where the
    /// `fork`/`exec` — and the reaping and queue-depth check that guard it —
    /// actually happen, so a caller that queues and never dispatches has
    /// commands that were decided, counted as allowed, and never run.
    ///
    /// # Side effects
    ///
    /// For each queued request: reaps finished children (booking their exit
    /// outcomes), drops the event if the configured queue depth of children is still
    /// pending, and otherwise spawns `sh -c <cmd>` without waiting for it. All
    /// of it is booked in [`Self::outcomes`]. A no-op when nothing is queued,
    /// which is every packet of a run with no `--on-*` command.
    pub fn dispatch_pending(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        // Moved out whole rather than iterated in place: `spawn_command` needs
        // `&mut self`, which a live borrow of `self.pending` would forbid.
        let mut queued = std::mem::take(&mut self.pending);
        for req in queued.drain(..) {
            self.spawn_command(&req.cmd, &req.env);
        }
        // Hand the emptied allocation back, so a run that fires a hook per
        // packet does not allocate a queue per packet. `spawn_command` cannot
        // queue anything, so nothing is being overwritten here.
        self.pending = queued;
    }

    /// Check and update rate limiting. Returns `true` if execution is allowed
    /// (always `true` when the configured limit is 0).
    ///
    /// # Side effects
    ///
    /// Resets the one-second window (and its exec count) when a second or more
    /// has elapsed. The count itself is booked by `spawn_command` on
    /// successful spawn, not here, so an allowed-but-failed spawn does not
    /// spend budget it never used.
    ///
    /// Requests already parked in `pending` are declared to the window: they
    /// have been allowed but not yet spawned, so their budget is spent in
    /// intent and not yet in the count. Without that, deferring the spawn
    /// would let a limit of N hand out N plus however many were queued.
    fn check_rate_limit(&mut self) -> bool {
        let reserved = u32::try_from(self.pending.len()).unwrap_or(u32::MAX);
        self.rate_window
            .allows_with_reserved(Instant::now(), reserved)
    }

    /// Reap completed child processes, booking their exit outcomes, to prevent
    /// zombies and update queue depth.
    ///
    /// A failing hook is recorded and reported here and nothing more: it is
    /// never retried and never allowed to interrupt the capture. The capture is
    /// the evidence, and it has to survive the conditions under which an
    /// automated response matters most.
    ///
    /// # Side effects
    ///
    /// Calls `try_wait` on every tracked child: completed ones are removed and
    /// counted in [`Self::outcomes`] (warning at each order of magnitude of
    /// failures), running ones kept, and a child whose status check errors is
    /// killed and reaped before removal so it does not linger as a zombie.
    fn reap_children(&mut self) {
        // Split the borrow: the ledger and the child list are disjoint fields.
        let outcomes = &mut self.outcomes;
        self.children
            .retain_mut(|tracked| match reap_action(&tracked.child.try_wait()) {
                ReapAction::Keep => true,
                ReapAction::Exited(status) => {
                    outcomes.record_exit(status, &tracked.cmd);
                    false
                }
                ReapAction::Cleanup => {
                    // Dropping a Child neither kills nor waits, so a check error
                    // (were the child simply forgotten) would leak a zombie.
                    // Best-effort kill + wait reaps it before we drop it.
                    outcomes.record_unknown(&tracked.cmd);
                    let _ = tracked.child.kill();
                    let _ = tracked.child.wait();
                    false
                }
            });
    }

    /// Spawn a shell command non-blocking with environment variables.
    ///
    /// SIP data is passed exclusively via environment variables — never
    /// interpolated into the command string — to prevent command injection.
    ///
    /// # Arguments
    ///
    /// * `cmd` — Shell command template, run via `sh -c`.
    /// * `env_vars` — `SIPNAB_*` name/value pairs set on the child.
    ///
    /// # Side effects
    ///
    /// Executes an external command: spawns `sh -c <cmd>` without waiting
    /// for it. First reaps finished children, booking their exit outcomes;
    /// if the pending-child queue is at its configured depth the event is
    /// dropped with a warning. On successful spawn the rate-limit exec count
    /// is incremented and the child is tracked (with its command) for later
    /// reaping; spawn failures are logged and swallowed. Every branch is
    /// counted in [`Self::outcomes`].
    fn spawn_command(&mut self, cmd: &Arc<str>, env_vars: &[(&str, String)]) {
        self.reap_children();

        if self.children.len() >= self.queue_depth {
            self.outcomes.queue_full = self.outcomes.queue_full.saturating_add(1);
            warn!(
                "Event exec queue depth ({}) exceeds limit ({}), dropping event",
                self.children.len(),
                self.queue_depth
            );
            return;
        }

        let mut command = self
            .hook_env
            .command(cmd, env_vars.iter().map(|(name, value)| (*name, value)));

        match command.spawn() {
            Ok(child) => {
                self.rate_window.record();
                self.outcomes.spawned = self.outcomes.spawned.saturating_add(1);
                self.children.push(TrackedChild {
                    child,
                    cmd: Arc::clone(cmd),
                });
            }
            Err(e) => {
                self.outcomes.spawn_failed = self.outcomes.spawn_failed.saturating_add(1);
                warn!("Failed to spawn event exec command `{cmd}`: {e}");
            }
        }
    }

    /// Reap children that have exited and book their outcomes, spawning
    /// nothing.
    ///
    /// Reaping otherwise happens only when a command is dispatched, so a
    /// caller waiting for earlier commands to finish would have to start new
    /// ones to see them settle, and on a loaded host the new ones outrun the
    /// old.
    pub fn reap_finished(&mut self) {
        self.reap_children();
    }

    /// Return the current queue depth (number of tracked children).
    pub fn queue_depth(&self) -> usize {
        self.children.len()
    }

    /// Requests decided but not yet spawned — non-zero only between a
    /// `queue_*` call and the matching [`Self::dispatch_pending`].
    ///
    /// Exists so a caller (and a test) can assert that the deferral really
    /// deferred: a hook whose command has already forked would show up in
    /// [`Self::queue_depth`] instead.
    pub fn pending_depth(&self) -> usize {
        self.pending.len()
    }
}

/// Report the hook totals once, at teardown.
///
/// Without this a run's last word on hook failures is whichever
/// order-of-magnitude line happened to be reached, which rounds 4,611 down to
/// "1000". This is an automated-response path: an operator who wired
/// `--on-dialog` to a firewall command and saw no error assumes the ban landed.
/// A run therefore has to say, exactly, how many of its commands worked and how
/// many did not — "no entries" and "entries I did not print" are the two
/// answers an operator must never have to distinguish.
///
/// Teardown waits for running commands for at most `HOOK_TEARDOWN_GRACE`, so
/// a reader of a hook's output after the run sees it; a hook that hangs must
/// not hold up the process longer, so commands still running then are named as
/// unfinished instead. (The `--alert-exec` teardown waits by the same rule.)
impl Drop for EventExecEngine {
    fn drop(&mut self) {
        // A request still parked here was decided, charged to the rate limiter
        // as allowed, and then never handed to the OS — a caller that queued
        // without dispatching. The ledger below has no honest column for that
        // (it is not a rate limit, not a full queue, not a failed spawn), so
        // say it directly rather than let the command vanish.
        if !self.pending.is_empty() {
            warn!(
                pending = self.pending.len(),
                "{} event exec command(s) were queued and never dispatched, so they \
                 did NOT run. Whatever they were supposed to do did not happen.",
                self.pending.len()
            );
        }
        self.settle_for_teardown();
        let counts = self.outcomes;
        if counts.spawned == 0 && counts.suppressed() == 0 {
            return;
        }
        if counts.any_trouble() {
            warn!(
                spawned = counts.spawned,
                succeeded = counts.succeeded,
                failed = counts.failed,
                unknown = counts.unknown,
                unfinished = counts.unfinished(),
                spawn_failed = counts.spawn_failed,
                rate_limited = counts.rate_limited,
                queue_full = counts.queue_full,
                "Event exec totals: {} command(s) run, {} succeeded, {} failed, \
                 {} with an unknowable status, {} still running when the \
                 teardown wait of up to {} s ended; {} event(s) ran no command at all (rate limit {}, \
                 queue full {}, spawn failed {}). Failing hooks were reported, \
                 never retried; the capture was unaffected.",
                counts.spawned,
                counts.succeeded,
                counts.failed,
                counts.unknown,
                counts.unfinished(),
                HOOK_TEARDOWN_GRACE.as_secs(),
                counts.suppressed(),
                counts.rate_limited,
                counts.queue_full,
                counts.spawn_failed,
            );
        } else {
            info!(
                spawned = counts.spawned,
                succeeded = counts.succeeded,
                failed = counts.failed,
                unfinished = counts.unfinished(),
                "Event exec totals: {} command(s) run, {} succeeded, {} failed, \
                 {} still running when the teardown wait of up to {} s ended",
                counts.spawned,
                counts.succeeded,
                counts.failed,
                counts.unfinished(),
                HOOK_TEARDOWN_GRACE.as_secs(),
            );
        }
    }
}

/// Legacy `%name` placeholders and the environment variable each one names.
/// No name is a prefix of another, so the first match is the only match.
const LEGACY_PLACEHOLDERS: &[(&str, &str)] = &[
    ("stream_json", "SIPNAB_STREAM_JSON"),
    ("call_id", "SIPNAB_CALL_ID"),
    ("method", "SIPNAB_METHOD"),
    ("detail", "SIPNAB_DETAIL"),
    ("jitter", "SIPNAB_JITTER"),
    ("state", "SIPNAB_STATE"),
    ("json", "SIPNAB_JSON"),
    ("from", "SIPNAB_FROM"),
    ("ssrc", "SIPNAB_SSRC"),
    ("loss", "SIPNAB_LOSS"),
    ("rule", "SIPNAB_RULE"),
    ("mos", "SIPNAB_MOS"),
    ("src", "SIPNAB_SRC"),
    ("to", "SIPNAB_TO"),
];

/// Rewrite legacy `%variable` placeholders to quoted `SIPNAB_*` references.
///
/// This provides backwards compatibility for users who have existing command
/// templates using the old `%call_id`, `%from`, etc. syntax. The values are
/// passed as environment variables, never interpolated into the command string,
/// and each reference expands as one word (see
/// [`crate::security::exec_placeholders::quote_placeholders`]).
fn migrate_template_vars(template: &str) -> String {
    crate::security::exec_placeholders::quote_placeholders(template, LEGACY_PLACEHOLDERS)
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests for template migration, rate limiting, MOS gating, and the
/// no-command no-op paths (no real hook commands are spawned).
#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    type TestError = Box<dyn std::error::Error>;

    /// A child whose status check errors must be cleaned up (killed and
    /// reaped), not silently forgotten — dropping a `Child` without waiting
    /// leaves a zombie. A still-running child is kept.
    #[test]
    fn reap_action_on_error_cleans_up() -> Result<(), TestError> {
        use std::io;
        use std::process::ExitStatus;
        assert!(matches!(
            reap_action(&Err(io::Error::other("boom"))),
            ReapAction::Cleanup
        ));
        assert!(matches!(
            reap_action(&Ok::<Option<ExitStatus>, io::Error>(None)),
            ReapAction::Keep
        ));
        Ok(())
    }

    /// Run `sh -c <cmd>` to completion and return its real exit status.
    fn status_of(cmd: &str) -> Result<ExitStatus, TestError> {
        Ok(Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .status()
            .map_err(|e| format!("sh should run: {e:?}"))?)
    }

    /// Fire the dialog hook `n` times, pausing so each child has exited before
    /// the next fire reaps it. Returns the ledger after a final reap.
    /// Fire `n` events and wait until every child they spawned has been reaped.
    ///
    /// Waits on the outcome, not on a clock. The previous version slept a fixed
    /// 10 ms per fire and reaped once, which assumes `sh -c` can start, run and
    /// exit inside that window. On a loaded machine it cannot, and the caller
    /// then reads zero outcomes for children that are alive and about to
    /// succeed or fail -- a test that reports "the hook did not fail" when the
    /// hook simply had not finished failing yet.
    ///
    /// That went red in CI while passing 20/20 locally, which is the signature
    /// of this exact bug: a sleep long enough on an idle box and too short on a
    /// busy one. The loop below is bounded, so a genuinely stuck child still
    /// fails the test rather than hanging it.
    fn fire_n(engine: &mut EventExecEngine, n: usize) -> Result<ExecOutcomeCounts, TestError> {
        let dialog = make_dialog()?;
        for _ in 0..n {
            engine.fire_dialog_event(&dialog);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            engine.reap_children();
            let out = engine.outcomes();
            // Every child that was spawned has now been accounted for, either
            // as a success or a failure. Cumulative across calls, which is what
            // the callers assert on.
            if out.succeeded + out.failed >= out.spawned {
                return Ok(out);
            }
            assert!(
                std::time::Instant::now() < deadline,
                "waited 30s and {} of {} spawned hooks were never reaped",
                out.spawned - (out.succeeded + out.failed),
                out.spawned
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    // ── Teardown waits, bounded, for hook commands still running ─────────
    //
    // A run used to exit a few milliseconds after it spawned its last hook,
    // and the hook's shell wrote its line after a reader of the file had
    // already read it (backlog DIALOG-HOOK-OUTPUT-ONCE-DIFFERED). A hook that
    // sleeps before it writes stands in for a shell the scheduler starts late.

    /// An engine whose dialog hook sleeps `delay` and then appends one `x` to
    /// a file in `dir`, or runs `tail` when given.
    fn slow_engine(
        dir: &std::path::Path,
        delay: &str,
        tail: &str,
    ) -> (EventExecEngine, std::path::PathBuf) {
        let out = dir.join("hook.out");
        let cmd = format!("sleep {delay}; printf x >> '{}'{tail}", out.display());
        (EventExecEngine::new(Some(cmd), None, 0, 3.5, 100), out)
    }

    /// Bytes the hooks wrote to `out` (0 when the file was never made).
    fn written(out: &std::path::Path) -> u64 {
        std::fs::metadata(out).map(|m| m.len()).unwrap_or(0)
    }

    /// Kill and reap every child an engine still tracks, so a test that
    /// started a long command leaves no process behind.
    fn kill_children(engine: &mut EventExecEngine) {
        for tracked in &mut engine.children {
            let _ = tracked.child.kill();
            let _ = tracked.child.wait();
        }
        engine.children.clear();
    }

    #[test]
    fn a_dialog_hook_sees_only_the_event_and_the_kept_variables() -> Result<(), TestError> {
        use std::ffi::OsString;
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("env");
        let mut engine = EventExecEngine::new(
            Some(format!("env > '{}'", out.display())),
            None,
            0,
            3.5,
            100,
        )
        .with_hook_env(HookEnv::from_vars(
            [
                ("PATH", "/usr/bin:/bin"),
                ("SIPNAB_API_KEY", "secret"),
                ("HOOK_TOKEN", "t"),
            ]
            .map(|(k, v)| (OsString::from(k), OsString::from(v))),
            &["HOOK_TOKEN".to_string()],
        ));
        engine.fire_dialog_event(&make_dialog()?);
        drop(engine);
        let text = std::fs::read_to_string(&out)?;
        let mut seen: Vec<&str> = text
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            // Variables the shell itself sets when they are missing.
            .filter(|k| !matches!(*k, "PWD" | "SHLVL" | "_" | "OLDPWD"))
            .collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            [
                "HOOK_TOKEN",
                "PATH",
                "SIPNAB_CALL_ID",
                "SIPNAB_FROM",
                "SIPNAB_JSON",
                "SIPNAB_METHOD",
                "SIPNAB_STATE",
                "SIPNAB_TO"
            ],
            "{text}"
        );
        Ok(())
    }

    /// A long identity does not leave an event without its hook, and the hook
    /// still gets a record that parses.
    #[test]
    fn a_long_identity_does_not_stop_the_hooks() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (dialogs, streams) = (dir.path().join("dialogs"), dir.path().join("streams"));
        let mut engine = EventExecEngine::new(
            Some(format!(
                "printf '%s' \"$SIPNAB_JSON\" > '{}'",
                dialogs.display()
            )),
            Some(format!(
                "printf '%s' \"$SIPNAB_STREAM_JSON\" > '{}'",
                streams.display()
            )),
            0,
            5.0,
            100,
        );
        let long = "\u{1}".repeat(22 * 1024);
        let mut dialog = make_dialog()?;
        dialog.call_id = long.clone();
        engine.fire_dialog_event(&dialog);
        let mut stream = make_stream()?;
        stream.codec = Some(long.clone());
        engine.fire_quality_event(&stream, quality::MosDelay::unknown());
        drop(engine);
        for (file, field) in [(&dialogs, "call_id"), (&streams, "codec")] {
            let record = std::fs::read_to_string(file)
                .map_err(|e| format!("the hook for {field} did not run: {e}"))?;
            let record: serde_json::Value = serde_json::from_str(&record)?;
            let kept = record[field].as_str().ok_or("the field is missing")?;
            assert!(
                !kept.is_empty() && long.starts_with(kept),
                "{field} keeps its start: {} bytes",
                kept.len()
            );
        }
        Ok(())
    }

    #[test]
    fn success_a_slow_hook_has_written_when_the_engine_is_dropped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut engine, out) = slow_engine(dir.path(), "0.3", "");
        engine.fire_dialog_event(&make_dialog()?);
        drop(engine);
        assert_eq!(written(&out), 1, "teardown must wait for the hook's write");
        Ok(())
    }

    #[test]
    fn success_every_slow_hook_has_written_when_the_engine_is_dropped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut engine, out) = slow_engine(dir.path(), "0.3", "");
        let dialog = make_dialog()?;
        for _ in 0..5 {
            engine.fire_dialog_event(&dialog);
        }
        drop(engine);
        assert_eq!(written(&out), 5, "teardown must wait for all five hooks");
        Ok(())
    }

    #[test]
    fn success_teardown_books_a_slow_hook_as_succeeded() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut engine, _out) = slow_engine(dir.path(), "0.3", "");
        engine.fire_dialog_event(&make_dialog()?);
        engine.settle_for_teardown();
        let counts = engine.outcomes();
        assert_eq!(counts.succeeded, 1, "the slow hook succeeded: {counts:?}");
        assert_eq!(
            counts.unfinished(),
            0,
            "nothing is still running: {counts:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_teardown_books_a_slow_failing_hook_as_failed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut engine, _out) = slow_engine(dir.path(), "0.3", "; exit 3");
        engine.fire_dialog_event(&make_dialog()?);
        engine.settle_for_teardown();
        let counts = engine.outcomes();
        assert_eq!(counts.failed, 1, "the slow hook failed: {counts:?}");
        assert_eq!(
            counts.unfinished(),
            0,
            "nothing is still running: {counts:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_hung_hook_does_not_hold_teardown_past_the_grace() -> Result<(), TestError> {
        let mut engine = EventExecEngine::new(Some("exec sleep 30".into()), None, 0, 3.5, 100);
        engine.teardown_grace = Duration::from_millis(200);
        engine.fire_dialog_event(&make_dialog()?);
        let started = Instant::now();
        engine.settle_for_teardown();
        let took = started.elapsed();
        let counts = engine.outcomes();
        kill_children(&mut engine);
        assert!(
            took < Duration::from_secs(10),
            "a 200 ms grace held teardown for {took:?}"
        );
        assert!(
            took >= Duration::from_millis(200),
            "teardown gave up after {took:?}, before its grace"
        );
        assert_eq!(
            counts.unfinished(),
            1,
            "the hung hook is unfinished: {counts:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_hung_hook_does_not_stop_a_slow_one_being_booked() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("hook.out");
        // `mkdir` is atomic: exactly one of the two hooks makes the directory
        // and hangs, the other writes, whichever the scheduler starts first.
        let cmd = format!(
            "if mkdir '{}' 2>/dev/null; then exec sleep 30; else sleep 0.3; printf x >> '{}'; fi",
            dir.path().join("first").display(),
            out.display()
        );
        let mut engine = EventExecEngine::new(Some(cmd), None, 0, 3.5, 100);
        engine.teardown_grace = Duration::from_secs(3);
        let dialog = make_dialog()?;
        engine.fire_dialog_event(&dialog);
        engine.fire_dialog_event(&dialog);
        engine.settle_for_teardown();
        let counts = engine.outcomes();
        kill_children(&mut engine);
        assert_eq!(
            written(&out),
            1,
            "the slow hook wrote before teardown ended"
        );
        assert_eq!(counts.succeeded, 1, "the slow hook is booked: {counts:?}");
        assert_eq!(
            counts.unfinished(),
            1,
            "the hung hook is unfinished: {counts:?}"
        );
        Ok(())
    }

    /// A [`SettleIo`] on a fake clock. Each reap returns the next entry of
    /// `running` (0 past its end); each pause moves the clock `step`; a stop
    /// is requested from the reap numbered `stop_at` (counted from 1) on.
    struct FakeWait<'a> {
        clock: Instant,
        step: Duration,
        running: &'a [usize],
        reaps: usize,
        pauses: usize,
        stop_at: Option<usize>,
        notices: Vec<(Duration, usize)>,
        start: Instant,
    }

    impl<'a> FakeWait<'a> {
        fn new(running: &'a [usize], step_ms: u64) -> Self {
            let start = Instant::now();
            FakeWait {
                clock: start,
                step: Duration::from_millis(step_ms),
                running,
                reaps: 0,
                pauses: 0,
                stop_at: None,
                notices: Vec::new(),
                start,
            }
        }
    }

    impl SettleIo for FakeWait<'_> {
        fn now(&mut self) -> Instant {
            self.clock
        }
        fn pause(&mut self) {
            self.pauses += 1;
            self.clock += self.step;
        }
        fn stop_requested(&mut self) -> bool {
            self.stop_at.is_some_and(|at| self.reaps >= at)
        }
        fn notice(&mut self, running: usize) {
            self.notices.push((self.clock - self.start, running));
        }
        fn reap(&mut self) -> usize {
            self.reaps += 1;
            self.running.get(self.reaps - 1).copied().unwrap_or(0)
        }
    }

    /// The pure loop of `settle_children`, driven by a fake clock with the
    /// shipped 1 s notice: returns how many times it reaped and paused.
    fn drive_settle(still_running: &[usize], grace_ms: u64, step_ms: u64) -> (usize, usize) {
        let mut io = FakeWait::new(still_running, step_ms);
        settle_children(
            &mut io,
            Duration::from_millis(grace_ms),
            HOOK_WAIT_NOTICE_AFTER,
        );
        (io.reaps, io.pauses)
    }

    #[test]
    fn success_a_wait_past_the_notice_time_gives_one_notice() {
        let running = [2usize; 50];
        let mut io = FakeWait::new(&running, 100);
        settle_children(&mut io, Duration::from_secs(30), Duration::from_secs(1));
        assert_eq!(
            io.notices,
            vec![(Duration::from_secs(1), 2)],
            "one notice, at 1 s, naming the two commands still running"
        );
    }

    #[test]
    fn success_a_stop_signal_ends_the_wait_at_once() {
        let running = [1usize; 1000];
        let mut io = FakeWait::new(&running, 100);
        io.stop_at = Some(15);
        settle_children(&mut io, Duration::from_secs(30), Duration::from_secs(1));
        assert_eq!(io.reaps, 15, "no reap after the one that saw the stop");
        assert_eq!(io.pauses, 14, "no pause after the stop");
    }

    #[test]
    fn success_the_notice_names_the_count_the_bound_and_the_way_out() {
        assert_eq!(
            hook_wait_notice(3, Duration::from_secs(30)),
            "sipnab: waiting up to 30 s for 3 hook commands to finish; \
             press Ctrl-C again to exit now",
            "the line the coordinator's design names"
        );
    }

    #[test]
    fn failure_a_wait_that_ends_before_the_notice_time_prints_nothing() {
        // Running for 900 ms (9 reaps 100 ms apart), then done.
        let running = [1usize, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0];
        let mut io = FakeWait::new(&running, 100);
        settle_children(&mut io, Duration::from_secs(30), Duration::from_secs(1));
        assert!(
            io.notices.is_empty(),
            "hooks done within 1 s: {:?}",
            io.notices
        );
    }

    #[test]
    fn failure_a_stop_before_the_notice_time_gives_no_notice() {
        let running = [1usize; 1000];
        let mut io = FakeWait::new(&running, 100);
        io.stop_at = Some(3);
        settle_children(&mut io, Duration::from_secs(30), Duration::from_secs(1));
        assert!(io.notices.is_empty(), "stopped at 200 ms: {:?}", io.notices);
    }

    #[test]
    fn failure_a_stop_ends_the_wait_even_with_nothing_else_finished() {
        let running = [5usize; 1000];
        let mut io = FakeWait::new(&running, 100);
        io.stop_at = Some(1);
        settle_children(&mut io, Duration::from_secs(30), Duration::from_secs(1));
        assert_eq!(
            (io.reaps, io.pauses),
            (1, 0),
            "a stop at the first reap waits for nothing"
        );
    }

    #[test]
    fn edge_a_wait_that_reaches_the_grace_gives_exactly_one_notice() {
        let running = [1usize; 1000];
        let mut io = FakeWait::new(&running, 100);
        settle_children(&mut io, Duration::from_secs(30), Duration::from_secs(1));
        assert_eq!(
            io.notices.len(),
            1,
            "one notice in a full 30 s wait: {:?}",
            io.notices
        );
        assert_eq!(io.pauses, 300, "thirty seconds of 100 ms pauses");
    }

    #[test]
    fn edge_the_notice_says_command_for_one() {
        assert_eq!(
            hook_wait_notice(1, Duration::from_secs(30)),
            "sipnab: waiting up to 30 s for 1 hook command to finish; \
             press Ctrl-C again to exit now",
            "one command, singular"
        );
    }

    #[test]
    fn success_a_signal_after_the_first_wait_began_is_a_stop() {
        let baseline = std::sync::OnceLock::new();
        assert!(
            !stop_since_baseline(&baseline, 1),
            "the first call sets the baseline"
        );
        assert!(
            stop_since_baseline(&baseline, 2),
            "one more signal is a stop"
        );
    }

    #[test]
    fn failure_a_signal_from_before_the_first_wait_is_not_a_stop() {
        let baseline = std::sync::OnceLock::new();
        assert!(
            !stop_since_baseline(&baseline, 1),
            "the Ctrl-C that ended the run"
        );
        assert!(!stop_since_baseline(&baseline, 1), "no new signal, no stop");
    }

    #[test]
    fn edge_the_baseline_is_kept_for_every_later_wait() {
        let baseline = std::sync::OnceLock::new();
        assert!(
            !stop_since_baseline(&baseline, 0),
            "first wait, no signal yet"
        );
        assert!(
            stop_since_baseline(&baseline, 1),
            "a signal in the first wait"
        );
        assert!(
            stop_since_baseline(&baseline, 1),
            "a later engine's wait ends too, without a further signal"
        );
    }

    #[test]
    fn edge_the_shipped_notice_time_is_one_second() {
        assert_eq!(
            HOOK_WAIT_NOTICE_AFTER,
            Duration::from_secs(1),
            "docs/integrations.md states this value"
        );
    }

    #[test]
    fn edge_settle_with_nothing_running_reaps_once_and_never_pauses() {
        assert_eq!(drive_settle(&[0], 5000, 5), (1, 0), "no hook, no wait");
    }

    #[test]
    fn edge_settle_stops_when_the_last_child_is_reaped() {
        assert_eq!(
            drive_settle(&[3, 2, 0], 5000, 5),
            (3, 2),
            "reaps until 0 are left, pausing between rounds"
        );
    }

    #[test]
    fn edge_settle_stops_at_the_deadline() {
        let (reaps, pauses) = drive_settle(&[1; 100], 50, 10);
        assert_eq!(pauses, 5, "five 10 ms pauses fill a 50 ms grace");
        assert_eq!(
            reaps, 6,
            "one reap before each pause and one at the deadline"
        );
    }

    #[test]
    fn edge_settle_with_zero_grace_reaps_once_and_never_pauses() {
        assert_eq!(
            drive_settle(&[4, 4], 0, 5),
            (1, 0),
            "a zero grace never waits"
        );
    }

    #[test]
    fn edge_the_shipped_grace_is_thirty_seconds() {
        assert_eq!(
            HOOK_TEARDOWN_GRACE,
            Duration::from_secs(30),
            "docs/integrations.md states this value"
        );
    }

    #[test]
    fn edge_teardown_with_no_hook_configured_takes_no_time() {
        let mut engine = EventExecEngine::new(None, None, 0, 3.5, 100);
        let started = Instant::now();
        engine.settle_for_teardown();
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "an engine with no hooks waited {:?}",
            started.elapsed()
        );
    }

    /// The reaper carries the exit status out instead of matching it with a
    /// wildcard. This is the defect itself: `Ok(Some(_)) => Remove` threw the
    /// status away, so a hook that failed and a hook that worked reached the
    /// same branch with the same (absent) information.
    #[test]
    fn reap_action_carries_the_exit_status() -> Result<(), TestError> {
        let good = status_of("exit 0")?;
        let bad = status_of("exit 7")?;
        let ReapAction::Exited(observed_good) = reap_action(&Ok(Some(good))) else {
            return Err("a finished child must report Exited".into());
        };
        let ReapAction::Exited(observed_bad) = reap_action(&Ok(Some(bad))) else {
            return Err("a finished child must report Exited".into());
        };
        assert!(observed_good.success(), "exit 0 is a success");
        assert!(!observed_bad.success(), "exit 7 is a failure");
        assert_eq!(
            observed_bad.code(),
            Some(7),
            "the exact exit code must survive the reaper"
        );
        Ok(())
    }

    /// A hook that exits non-zero and a hook that exits zero produce different
    /// ledgers. Before the fix both produced the same one: nothing.
    #[test]
    fn failing_hook_is_counted_separately_from_a_succeeding_one() -> Result<(), TestError> {
        let mut succeeding = EventExecEngine::new(
            Some("exit 0".to_string()),
            None,
            0,
            3.0,
            DEFAULT_QUEUE_DEPTH,
        );
        let good = fire_n(&mut succeeding, 3)?;
        let mut failing = EventExecEngine::new(
            Some("exit 7".to_string()),
            None,
            0,
            3.0,
            DEFAULT_QUEUE_DEPTH,
        );
        let bad = fire_n(&mut failing, 3)?;

        assert_ne!(good, bad, "the two runs must be distinguishable");
        // Positive control on the success side: a fix that counted every
        // reaped child as a failure, or that counted nothing at all, would
        // still satisfy assert_ne alone.
        assert_eq!(good.spawned, 3);
        assert_eq!(good.succeeded, 3, "every `exit 0` is a success");
        assert_eq!(good.failed, 0, "no `exit 0` may be booked as a failure");
        assert_eq!(bad.spawned, 3);
        assert_eq!(bad.failed, 3, "every `exit 7` is a failure");
        assert_eq!(bad.succeeded, 0, "no `exit 7` may be booked as a success");
        Ok(())
    }

    /// A failing hook must not change capture behavior: it is not retried, and
    /// it does not stop later hooks from running.
    #[test]
    fn failing_hook_does_not_disarm_later_hooks() -> Result<(), TestError> {
        let mut engine = EventExecEngine::new(
            Some("exit 7".to_string()),
            None,
            0,
            3.0,
            DEFAULT_QUEUE_DEPTH,
        );
        let after_first = fire_n(&mut engine, 1)?;
        assert_eq!(after_first.failed, 1, "the first hook failed");
        let after_more = fire_n(&mut engine, 2)?;
        assert_eq!(
            after_more.spawned, 3,
            "a failed hook must not stop later events from running theirs"
        );
        assert_eq!(
            after_more.failed, 3,
            "each failure is booked once — no retries"
        );
        Ok(())
    }

    /// Every spawned command lands in exactly one bucket, so `unfinished` is
    /// what has not been accounted for yet rather than a free-floating number.
    #[test]
    fn outcome_counts_account_for_every_spawn() -> Result<(), TestError> {
        let counts = ExecOutcomeCounts {
            spawned: 10,
            succeeded: 4,
            failed: 3,
            unknown: 1,
            spawn_failed: 2,
            rate_limited: 5,
            queue_full: 7,
        };
        assert_eq!(counts.settled(), 8);
        assert_eq!(counts.unfinished(), 2);
        assert_eq!(counts.suppressed(), 14);
        assert!(counts.any_trouble());
        let clean = ExecOutcomeCounts {
            spawned: 3,
            succeeded: 3,
            ..Default::default()
        };
        assert_eq!(clean.unfinished(), 0);
        assert!(!clean.any_trouble(), "an all-success run is not trouble");
        Ok(())
    }

    /// Failure reporting escalates by order of magnitude: the first failure is
    /// always reported, and a broken hook firing at packet rate does not turn
    /// the log into the flood it is reporting.
    #[test]
    fn order_of_magnitude_reports_first_then_decades() -> Result<(), TestError> {
        for n in [1u64, 10, 100, 1000, 10_000] {
            assert!(is_order_of_magnitude(n), "{n} is a power of ten");
        }
        for n in [0u64, 2, 9, 11, 99, 101, 999] {
            assert!(!is_order_of_magnitude(n), "{n} is not a power of ten");
        }
        Ok(())
    }

    /// An event whose command is held back by the rate limit is counted, not
    /// dropped without trace — a run that ran no commands has to be able to say
    /// whether that is because none were needed or because all were suppressed.
    #[test]
    fn rate_limited_events_are_counted() -> Result<(), TestError> {
        let mut engine = EventExecEngine::new(
            Some("exit 0".to_string()),
            None,
            2,
            3.0,
            DEFAULT_QUEUE_DEPTH,
        );
        let dialog = make_dialog()?;
        for _ in 0..5 {
            engine.fire_dialog_event(&dialog);
        }
        let counts = engine.outcomes();
        assert_eq!(counts.spawned, 2, "the limit of 2 per second is honored");
        assert_eq!(
            counts.rate_limited, 3,
            "the other 3 events are on the books"
        );
        assert_eq!(counts.suppressed(), 3);
        Ok(())
    }

    // The per-RTP-packet hot path guards the quality-event work on this; it must
    // be true iff a command is configured (else fire_quality_event no-ops and the
    // guard lets the hot path skip the StreamKey rebuild + store lookup).
    /// `quality_events_enabled` is true iff an `--on-quality` command is set.
    #[test]
    fn quality_events_enabled_tracks_command() -> Result<(), TestError> {
        let off = EventExecEngine::new(None, None, 0, 4.0, DEFAULT_QUEUE_DEPTH);
        assert!(!off.quality_events_enabled());
        let on = EventExecEngine::new(
            None,
            Some("echo hi".to_string()),
            0,
            4.0,
            DEFAULT_QUEUE_DEPTH,
        );
        assert!(on.quality_events_enabled());
        Ok(())
    }

    use crate::capture::parse::TransportProto;
    use crate::rtp::parser::RtpHeader;
    use crate::rtp::stream::{RtpStream, StreamKey};
    use crate::sip::dialog::SipDialog;
    use crate::sip::parser::parse_sip;
    use chrono::{DateTime, Utc};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    /// The loopback IPv4 address used for all synthetic messages.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed timestamp (2024-06-15 12:00:00 UTC) for determinism.
    fn ts() -> Result<DateTime<Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("a valid UTC time")?,
        )
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// Build a minimal dialog from a single INVITE.
    fn make_dialog() -> Result<SipDialog, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: exec-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        Ok(SipDialog::new(&msg).ok_or("should create dialog")?)
    }

    /// Build a fresh single-packet PCMU RTP stream with SSRC 0xAABBCCDD.
    fn make_stream() -> Result<RtpStream, TestError> {
        let key = StreamKey {
            ssrc: 0xAABBCCDD,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let hdr = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 100,
            timestamp: 0,
            ssrc: 0xAABBCCDD,
            payload_offset: 12,
        };
        Ok(RtpStream::new(key, &hdr, ts()?))
    }

    /// `%call_id` migrates to `$SIPNAB_CALL_ID`.
    #[test]
    fn migrate_template_vars_call_id() -> Result<(), TestError> {
        let migrated = migrate_template_vars("echo %call_id");
        assert_eq!(migrated, "echo \"${SIPNAB_CALL_ID}\"");
        Ok(())
    }

    /// Run a migrated legacy template through `sh -c` the way a hook runs,
    /// with `SIPNAB_FROM` set to `value`, inside a directory holding one file
    /// so an unquoted `*` would visibly glob. Returns stdout.
    fn run_migrated(template: &str, value: &str) -> Result<String, TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(dir.path().join("glob-would-match-this"), b"")
            .map_err(|e| format!("seed file: {e:?}"))?;
        let out = Command::new("sh")
            .arg("-c")
            .arg(migrate_template_vars(template))
            .env("SIPNAB_FROM", value)
            .current_dir(dir.path())
            .output()
            .map_err(|e| format!("sh should run: {e:?}"))?;
        Ok(String::from_utf8(out.stdout).map_err(|e| format!("utf-8 stdout: {e:?}"))?)
    }

    /// A captured From value must reach a legacy `%from` hook as ONE argument,
    /// byte for byte: no word splitting on its spaces, no glob expansion of
    /// its `*`. An unquoted `$SIPNAB_FROM` fails both (CWE-78).
    #[test]
    fn legacy_placeholder_is_one_unexpanded_argument() -> Result<(), TestError> {
        let hostile = "a  b * -o /etc/x";
        assert_eq!(
            run_migrated("printf '<%s>' %from", hostile)?,
            format!("<{hostile}>")
        );
        Ok(())
    }

    /// Every legacy name reaches the hook as its own variable's value, so no
    /// shorter name (`%src`, `%state`) captures a longer one (`%ssrc`,
    /// `%stream_json`), and each value arrives as one unsplit word.
    #[test]
    fn every_legacy_placeholder_reaches_its_own_variable() -> Result<(), TestError> {
        let names = [
            "json",
            "call_id",
            "from",
            "to",
            "state",
            "method",
            "stream_json",
            "ssrc",
            "mos",
            "jitter",
            "loss",
            "src",
            "rule",
            "detail",
        ];
        assert_eq!(names.len(), LEGACY_PLACEHOLDERS.len());
        for (a, _) in LEGACY_PLACEHOLDERS {
            for (b, _) in LEGACY_PLACEHOLDERS {
                assert!(a == b || !b.starts_with(a), "%{a} is a prefix of %{b}");
            }
        }
        for name in names {
            let var = format!("SIPNAB_{}", name.to_uppercase());
            let value = format!("{name} value *");
            let out = Command::new("sh")
                .arg("-c")
                .arg(migrate_template_vars(&format!("printf '<%s>' %{name}")))
                .env(&var, &value)
                .output()
                .map_err(|e| format!("sh should run: {e:?}"))?;
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                format!("<{value}>"),
                "%{name} must expand {var}"
            );
        }
        Ok(())
    }

    /// Multiple `%` placeholders in one template all migrate.
    #[test]
    fn migrate_template_vars_multiple() -> Result<(), TestError> {
        let migrated = migrate_template_vars("notify --from=%from --to=%to --state=%state");
        assert_eq!(
            migrated,
            "notify --from=\"${SIPNAB_FROM}\" --to=\"${SIPNAB_TO}\" --state=\"${SIPNAB_STATE}\""
        );
        Ok(())
    }

    /// The command template is stored verbatim — values are only ever
    /// passed as env vars, never interpolated (injection defense).
    #[test]
    fn env_var_injection_prevents_command_injection() -> Result<(), TestError> {
        // A malicious call-id with shell metacharacters should NOT be
        // interpolated into the command string. It is only passed as an env var.
        let engine = EventExecEngine::new(
            Some("echo $SIPNAB_CALL_ID".to_string()),
            None,
            10,
            3.0,
            DEFAULT_QUEUE_DEPTH,
        );
        // The command template should be stored as-is (after migration)
        assert_eq!(
            engine.on_dialog_cmd.as_deref(),
            Some("echo $SIPNAB_CALL_ID")
        );
        Ok(())
    }

    /// With rate_limit=10, exactly 10 of 15 exec attempts are allowed.
    #[test]
    fn rate_limiting_blocks_excess() -> Result<(), TestError> {
        let mut engine =
            EventExecEngine::new(Some("true".to_string()), None, 10, 3.0, DEFAULT_QUEUE_DEPTH);

        let _dialog = make_dialog()?;
        let mut fired = 0;

        for _ in 0..15 {
            if engine.check_rate_limit() {
                engine.rate_window.record();
                fired += 1;
            }
        }

        assert_eq!(fired, 10, "should only allow 10 execs with rate_limit=10");
        Ok(())
    }

    /// Low jitter and zero loss yield an estimated MOS above 4.0.
    #[test]
    fn mos_estimation_good_quality() -> Result<(), TestError> {
        // Good conditions: low jitter, no loss — uses canonical estimate_mos
        let mos = quality::estimate_mos(5.0, 0.0, Some("PCMU"));
        assert!(
            mos > 4.0,
            "good conditions should give MOS > 4.0: got {mos}"
        );
        Ok(())
    }

    /// High jitter and heavy loss yield an estimated MOS below 3.0.
    #[test]
    fn mos_estimation_bad_quality() -> Result<(), TestError> {
        // Bad conditions: high jitter, significant loss — uses canonical estimate_mos
        let mos = quality::estimate_mos(150.0, 15.0, None);
        assert!(mos < 3.0, "bad conditions should give MOS < 3.0: got {mos}");
        Ok(())
    }

    /// Firing events with no commands configured neither panics nor spawns.
    #[test]
    fn no_cmd_configured_noop() -> Result<(), TestError> {
        let mut engine = EventExecEngine::new(None, None, 10, 3.0, DEFAULT_QUEUE_DEPTH);
        // Should not panic or spawn anything
        engine.fire_dialog_event(&make_dialog()?);

        let stream = make_stream()?;
        engine.fire_quality_event(&stream, quality::MosDelay::unknown());
        Ok(())
    }

    /// A fresh engine reports queue depth 0.
    #[test]
    fn queue_depth_tracking() -> Result<(), TestError> {
        let engine = EventExecEngine::new(None, None, 10, 3.0, DEFAULT_QUEUE_DEPTH);
        assert_eq!(engine.queue_depth(), 0);
        Ok(())
    }

    /// Queueing a dialog event decides it without forking: nothing reaches the
    /// OS until `dispatch_pending`.
    ///
    /// This is the property the batch receive loop relies on to keep
    /// `fork`/`exec` out of the section where it holds both store write locks.
    /// A regression that spawned from `queue_dialog_event` would put the
    /// syscall straight back under the guards, and would be invisible in the
    /// output of any capture.
    #[test]
    fn queueing_a_dialog_event_spawns_nothing_until_dispatch() -> Result<(), TestError> {
        let mut engine =
            EventExecEngine::new(Some("true".to_string()), None, 0, 3.0, DEFAULT_QUEUE_DEPTH);
        let dialog = make_dialog()?;

        engine.queue_dialog_event(&dialog);
        assert_eq!(engine.pending_depth(), 1, "the request must be parked");
        assert_eq!(
            engine.outcomes().spawned,
            0,
            "queueing must not hand anything to the OS"
        );
        assert_eq!(engine.queue_depth(), 0, "no child may exist yet");

        engine.dispatch_pending();
        assert_eq!(engine.pending_depth(), 0, "dispatch must empty the queue");
        assert_eq!(engine.outcomes().spawned, 1, "dispatch must spawn it");
        Ok(())
    }

    /// The same, for the quality hook: the MOS gate and the JSON render happen
    /// at queue time (they read the stream), the spawn does not.
    #[test]
    fn queueing_a_quality_event_spawns_nothing_until_dispatch() -> Result<(), TestError> {
        let mut engine =
            EventExecEngine::new(None, Some("true".to_string()), 0, 5.0, DEFAULT_QUEUE_DEPTH);
        let mut stream = make_stream()?;
        // Loss high enough that the E-model MOS lands below the 5.0 threshold.
        stream.packet_count = 100;
        stream.lost_packets = 50;

        engine.queue_quality_event(&stream, quality::MosDelay::unknown());
        assert_eq!(engine.pending_depth(), 1, "the request must be parked");
        assert_eq!(engine.outcomes().spawned, 0, "queueing must not fork");

        engine.dispatch_pending();
        assert_eq!(engine.pending_depth(), 0);
        assert_eq!(engine.outcomes().spawned, 1, "dispatch must spawn it");
        Ok(())
    }

    /// `SIPNAB_LOSS` carries the shared loss figure, not a private copy of
    /// the arithmetic.
    ///
    /// This file used to carry `loss_pct`, byte-identical to the TUI's
    /// `loss_percent`. It could not simply call the TUI's copy — that one was
    /// `pub(in crate::tui)` and this module is outside it — which is exactly
    /// how a second implementation gets written instead of a call.
    ///
    /// What reaches the operator's hook script is the reason this is pinned
    /// here and not left to the dashboard's test alone: this number leaves the
    /// process. It becomes an argument to somebody's alerting command, and a
    /// threshold tuned against 11.1% fires differently from one tuned against
    /// 10.0% — the same 90-received/10-lost pair that separates the correct
    /// denominator from the plausible wrong one.
    #[test]
    fn the_quality_hook_exports_the_shared_loss_figure() -> Result<(), TestError> {
        let mut engine =
            EventExecEngine::new(None, Some("true".to_string()), 0, 5.0, DEFAULT_QUEUE_DEPTH);
        let mut stream = make_stream()?;
        stream.packet_count = 90;
        stream.lost_packets = 10;
        let expected = stream.loss_percent();
        assert!(
            (expected - 10.0).abs() < f64::EPSILON,
            "the fixture must be one a wrong denominator gets wrong: {expected}"
        );

        engine.queue_quality_event(&stream, quality::MosDelay::unknown());
        let request = engine.pending.first().ok_or("the event must be queued")?;
        let loss = request
            .env
            .iter()
            .find(|(k, _)| *k == "SIPNAB_LOSS")
            .map(|(_, v)| v.as_str())
            .ok_or("SIPNAB_LOSS must be exported")?;

        assert_eq!(
            loss,
            format!("{expected:.1}"),
            "the exported loss must be RtpStream::loss_percent, not this \
             module's own arithmetic"
        );
        assert_eq!(loss, "10.0", "and that figure is 10 lost out of 100 sent");

        engine.dispatch_pending();
        Ok(())
    }

    /// A gate that rejects the event queues nothing, so `dispatch_pending` has
    /// nothing to run — the deferral must not turn a suppressed event into a
    /// command.
    #[test]
    fn a_suppressed_event_queues_nothing() -> Result<(), TestError> {
        // No command configured at all.
        let mut none = EventExecEngine::new(None, None, 0, 3.0, DEFAULT_QUEUE_DEPTH);
        none.queue_dialog_event(&make_dialog()?);
        assert_eq!(none.pending_depth(), 0);

        // Rate limit of 1/s: the second event in the same window is booked as
        // rate-limited and never queued.
        let mut limited =
            EventExecEngine::new(Some("true".to_string()), None, 1, 3.0, DEFAULT_QUEUE_DEPTH);
        let dialog = make_dialog()?;
        limited.queue_dialog_event(&dialog);
        limited.queue_dialog_event(&dialog);
        assert_eq!(limited.pending_depth(), 1, "only the allowed one is queued");
        assert_eq!(limited.outcomes().rate_limited, 1);
        limited.dispatch_pending();
        assert_eq!(limited.outcomes().spawned, 1);
        Ok(())
    }

    /// `fire_dialog_event` stays the queue-then-dispatch pair, so the direct
    /// callers (and every existing test of them) still see one spawn per call
    /// and the two paths cannot drift apart.
    #[test]
    fn firing_directly_still_spawns_immediately() -> Result<(), TestError> {
        let mut engine =
            EventExecEngine::new(Some("true".to_string()), None, 0, 3.0, DEFAULT_QUEUE_DEPTH);
        engine.fire_dialog_event(&make_dialog()?);
        assert_eq!(engine.outcomes().spawned, 1);
        assert_eq!(engine.pending_depth(), 0, "nothing may be left parked");
        Ok(())
    }

    /// The declared queue depth is what decides how many slow hooks may run at
    /// once, and it can silently outrank `--exec-rate-limit`.
    ///
    /// A hook that outlives the one-second rate window is still occupying a
    /// slot when the next second's budget arrives, so on a busy trunk the
    /// live-child ceiling — not the rate limit — is what events actually hit.
    /// Both runs below leave the rate limit unlimited, so the only thing
    /// separating a dropped event from a spawned one is the depth.
    #[test]
    fn the_declared_queue_depth_decides_how_many_slow_hooks_run_at_once() -> Result<(), TestError> {
        // `exec`, so the tracked child is the sleeper and `kill_children`
        // below ends it rather than leaving it to teardown's grace.
        let slow = || Some("exec sleep 5".to_string());
        let dialog = make_dialog()?;

        let mut shallow = EventExecEngine::new(slow(), None, 0, 3.0, 2);
        for _ in 0..4 {
            shallow.fire_dialog_event(&dialog);
        }
        assert_eq!(
            shallow.outcomes().spawned,
            2,
            "a depth of two admits two children and no more"
        );
        assert_eq!(
            shallow.outcomes().queue_full,
            2,
            "the other two events must be booked as dropped, not lost"
        );

        let mut deep = EventExecEngine::new(slow(), None, 0, 3.0, 8);
        for _ in 0..4 {
            deep.fire_dialog_event(&dialog);
        }
        assert_eq!(
            deep.outcomes().spawned,
            4,
            "the same four events at a depth of eight must all run"
        );
        assert_eq!(deep.outcomes().queue_full, 0);
        kill_children(&mut shallow);
        kill_children(&mut deep);
        Ok(())
    }

    /// `dispatch_pending` on an empty queue is a no-op — the common case, once
    /// per packet, on every run with no `--on-*` command.
    #[test]
    fn dispatching_an_empty_queue_does_nothing() -> Result<(), TestError> {
        let mut engine = EventExecEngine::new(None, None, 0, 3.0, DEFAULT_QUEUE_DEPTH);
        engine.dispatch_pending();
        assert_eq!(engine.outcomes(), ExecOutcomeCounts::default());
        Ok(())
    }

    /// Both dialog and quality templates are migrated at construction.
    #[test]
    fn legacy_template_migration_at_construction() -> Result<(), TestError> {
        let engine = EventExecEngine::new(
            Some("echo %call_id %from".to_string()),
            Some("alert %mos %jitter".to_string()),
            10,
            3.0,
            DEFAULT_QUEUE_DEPTH,
        );
        assert_eq!(
            engine.on_dialog_cmd.as_deref(),
            Some("echo \"${SIPNAB_CALL_ID}\" \"${SIPNAB_FROM}\"")
        );
        assert_eq!(
            engine.on_quality_cmd.as_deref(),
            Some("alert \"${SIPNAB_MOS}\" \"${SIPNAB_JITTER}\"")
        );
        Ok(())
    }
}
