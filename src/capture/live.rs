// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Live network device capture.
//!
//! Opens a pcap handle on a network interface in promiscuous mode and sends
//! captured packets through a crossbeam channel. The capture loop respects
//! the global shutdown flag from [`crate::signals`] and applies optional BPF
//! filters, packet count limits, and duration limits.

use super::channel::{PacketTx, SourceEnd, Unread};
use anyhow::{Context, Result};
use chrono::{DateTime, TimeZone, Utc};

use super::CaptureConfig;
use super::packet::Packet;
use super::reconfigure::{ReconfigureHandle, apply_pending};
use crate::signals;

/// How long [`wait_readable`] blocks before returning control to the capture
/// loop so it can re-check the shutdown flag and the count/duration limits.
///
/// pcap's own read timeout is unreliable on the Linux `any` pseudo-device and
/// some drivers (it may not fire at all when the interface is idle), so we do
/// not depend on it for liveness — we poll the capture fd ourselves with this
/// bounded interval. This is what makes `--duration` / Ctrl-C take effect even
/// when no packets are arriving.
#[cfg(unix)]
const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// How often the capture's breaker checks whether to break a read that will
/// not return by itself (NM2): the loop's own idle cadence, so a stop takes
/// effect as quickly on a netmap link as on any other.
const BREAKER_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// The longest a stopped capture goes on delivering what it captured before
/// the stop. The receive loops wait as long for their queue. Past it the rest
/// is counted as unread and reported. Three seconds because a supervisor's
/// own patience starts at ten (`docker stop`), and a fleet member may spend
/// five more after this.
pub(crate) const DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long the capture buffer has to stay empty before a drain believes it.
///
/// The kernel hands over a partly filled TPACKET_V3 block only when its retire
/// timer has fired twice over it, `BATCHED_READ_TIMEOUT_MS` apart and rounded
/// up to its tick: under 20 ms. The rest is for a loaded host. A capture whose
/// counters already prove the buffer empty does not wait at all.
const DRAIN_SETTLE: std::time::Duration = std::time::Duration::from_millis(100);

/// How long a stopped capture goes on capturing. A program that sends its last
/// packet and then stops sipnab has that packet on its way through the kernel:
/// a busy host, or one with threaded interrupts, brings it to the capture
/// socket milliseconds after the send returned.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_millis(20);

/// How long a stop spends counting the packets it gives up.
const COUNT_LIMIT: std::time::Duration = std::time::Duration::from_millis(250);

/// pcap read timeout (ms) used when immediate mode is on — the interactive
/// path, where libpcap is pinned to TPACKET_V2.
///
/// On V2 this is only the upper bound libpcap waits inside one read before
/// giving up, and immediate delivery means it rarely gets there. Kept at the
/// long-standing 100 ms.
const IMMEDIATE_READ_TIMEOUT_MS: i32 = 100;

/// pcap read timeout (ms) used when immediate mode is off — the headless path,
/// where libpcap selects TPACKET_V3.
///
/// Deliberately short, and this is the whole cost of choosing V3. libpcap
/// copies the read timeout into the ring request as `tp_retire_blk_tov`, the
/// kernel's *block retire* timer: a partially-filled block is not handed to
/// userspace until either it fills or that many milliseconds elapse. Inheriting
/// the 100 ms above would therefore have added up to 100 ms of delivery latency
/// to every packet on a link too quiet to fill a block — a real regression
/// traded for ring depth, and one nothing in the output would have shown.
///
/// 5 ms bounds that at a twentieth of the poll interval the loop already
/// tolerates when idle, while still letting a busy link batch heavily: the
/// timer only decides anything for blocks that do not fill first, and at even
/// 100k packets/s a 5 ms block holds hundreds of packets.
const BATCHED_READ_TIMEOUT_MS: i32 = 5;

/// The pcap read timeout to open with, given whether immediate mode is on.
///
/// A function rather than a literal at the call site because the two values
/// mean different things to libpcap (a read bound vs a kernel block-retire
/// timer) and the batched one is only safe while it stays small — which the
/// tests pin.
fn read_timeout_ms(immediate: bool) -> i32 {
    if immediate {
        IMMEDIATE_READ_TIMEOUT_MS
    } else {
        BATCHED_READ_TIMEOUT_MS
    }
}

/// Result of waiting for a capture fd to become readable.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitResult {
    /// Data is available; call `next_packet()`.
    Readable,
    /// The wait window elapsed with no data — re-check loop conditions.
    TimedOut,
}

/// Convert a [`Duration`](std::time::Duration) into a `poll(2)` timeout in
/// milliseconds, clamped to `[0, c_int::MAX]`.
///
/// The clamp is load-bearing: an unchecked cast of a large duration can wrap to
/// a negative value, and a negative `poll` timeout means "block forever" — the
/// exact failure mode we are fixing. We never want that, so we saturate.
#[cfg(unix)]
fn poll_timeout_millis(timeout: std::time::Duration) -> libc::c_int {
    timeout.as_millis().min(libc::c_int::MAX as u128) as libc::c_int
}

/// Wait up to `timeout` for `fd` to become readable.
///
/// Returns [`WaitResult::Readable`] as soon as data is available, or
/// [`WaitResult::TimedOut`] when the window elapses (or a signal interrupts the
/// call — surfacing promptly lets the loop notice a shutdown request). A closed
/// or otherwise invalid fd (`POLLNVAL`) is reported as an error rather than a
/// spurious `Readable`, which — paired with a non-blocking `next_packet()` that
/// returns nothing — would otherwise hot-spin.
#[cfg(unix)]
fn wait_readable(
    fd: std::os::unix::io::RawFd,
    timeout: std::time::Duration,
) -> std::io::Result<WaitResult> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid, owned pollfd for the duration of the call
    // and the count (1) matches; `poll` only writes `revents`.
    let ret = unsafe {
        libc::poll(
            &mut pfd as *mut libc::pollfd,
            1,
            poll_timeout_millis(timeout),
        )
    };
    // errno is read here, straight after the call, before anything can
    // overwrite it.
    let ready = if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret)
    };
    poll_outcome(ready, pfd.revents)
}

/// What one `poll(2)` result means for the capture loop.
///
/// `ready` is the call's return value, or the error it failed with; `revents`
/// is what it reported for the one descriptor. Separate from
/// [`wait_readable`] because two of these answers -- an interrupted call and
/// a failed one -- cannot be produced on demand by a real descriptor.
#[cfg(unix)]
fn poll_outcome(
    ready: std::io::Result<libc::c_int>,
    revents: libc::c_short,
) -> std::io::Result<WaitResult> {
    let ready = match ready {
        Ok(n) => n,
        // EINTR: a signal arrived. Treat as a timeout so the loop re-checks the
        // shutdown flag immediately instead of erroring out.
        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
            return Ok(WaitResult::TimedOut);
        }
        Err(err) => return Err(err),
    };
    if ready == 0 {
        return Ok(WaitResult::TimedOut);
    }
    if revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::other("poll: invalid capture fd (POLLNVAL)"));
    }
    // POLLIN, or POLLERR/POLLHUP — let next_packet() surface any real error.
    Ok(WaitResult::Readable)
}

/// Run a live capture loop on the given network device.
///
/// Opens the device with the parameters from `config`, applies any BPF filter,
/// then loops reading packets until shutdown is requested, the count limit is
/// reached, or the duration limit expires.
///
/// This function blocks and is intended to be called from a dedicated thread.
///
/// # Arguments
///
/// * `device` - interface name (`"any"` is never promiscuous).
/// * `config` - snaplen, kernel buffer size, promiscuous flag, BPF filter,
///   and count/duration limits.
/// * `tx` - channel the captured `Packet`s are sent into.
/// * `ready_tx` - optional one-shot channel: receives `Ok(())` once the
///   device is open and filtered (so the caller can drop privileges), or
///   `Err(msg)` on open/filter failure.
///
/// # Returns
///
/// `Ok(())` on shutdown, count limit, duration limit, or receiver drop.
///
/// # Errors
///
/// Fails when the device cannot be opened/activated (the message appends the
/// available-device list for non-permission failures), the BPF filter does
/// not compile, non-blocking mode cannot be set, or polling/reading the
/// capture fd hits a fatal error.
///
/// # Side effects
///
/// Opens a capture socket (promiscuous unless disabled), sends packets on
/// `tx`, signals `ready_tx`, blocks up to `POLL_INTERVAL` per idle poll,
/// checks the global shutdown flag, and logs progress via tracing.
pub fn capture_live(
    device: &str,
    config: &CaptureConfig,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    reconfigure: Option<ReconfigureHandle>,
) -> Result<()> {
    capture_live_group(device, config, tx, ready_tx, None, None, reconfigure)
}

/// How many sockets a fanout request resolves to, and why.
///
/// Pure so the decision can be tested without a capture device: the interesting
/// cases are all "do not fan out", and each has a different reason a reader
/// needs to see in a log line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FanoutPlan {
    /// One socket, no group. `PACKET_FANOUT` was not asked for, is not
    /// available on this platform, or the kernel refused the probe.
    Solo(&'static str),
    /// `n` sockets sharing one group.
    Group(usize),
}

/// Decide the plan from the request and the platform. The kernel probe is the
/// caller's job; this answers everything knowable without touching a device.
pub(crate) fn plan_fanout(sockets: usize) -> FanoutPlan {
    if !cfg!(target_os = "linux") {
        return FanoutPlan::Solo("PACKET_FANOUT is Linux-only");
    }
    match sockets {
        0 | 1 => FanoutPlan::Solo("one socket requested"),
        n => FanoutPlan::Group(n),
    }
}

/// A frame pointer is `<source>#<ordinal>`. Under `PACKET_FANOUT` the source
/// used to be the DEVICE NAME -- one string for however many sockets the group
/// opened on it -- so a counter per socket would mint `eth0#0` from every one
/// of them: several different frames sharing one name. Following such a
/// pointer returns bytes that are not the ones described, which is worse than
/// following nothing, and no `is_some()` check downstream can tell them apart.
///
/// Stage two withheld the ordinal for that reason, which left `--cores N` on a
/// live device -- the mode carrying the MOST frames -- as the only one with no
/// provenance at all. The collision was never in the counter, though. It was
/// in the NAME. A socket stamping `eth0[2]` cannot mint the same pointer as
/// one stamping `eth0[3]`, whatever either counter does, so naming the sockets
/// apart removes the collision and each can number its own frames.
///
/// The rejected alternative was one shared atomic across the group, and the
/// objection to it stands: a per-packet atomic on the contended path, bought
/// for the one live mode that exists to shed load. Naming them apart costs no
/// shared state at all, so it needs no measurement to justify.
///
/// What the pointer promises is unchanged. A live frame is gone the instant it
/// is read and resolves on no source; an ordinal buys identity and ORDER, and
/// per-socket order is the real order for a socket that is its own shard.
///
/// Pure so the decision is testable without a capture device.
pub(crate) fn frame_counter_for(
    _fanout_group: Option<u16>,
) -> Option<crate::capture::packet::FrameCounter> {
    Some(crate::capture::packet::FrameCounter::new())
}

/// The source name a socket stamps on its frames.
///
/// Qualified by socket index under a fanout group, bare otherwise. The
/// qualified form is what lets each socket keep its own numbering; see
/// [`frame_counter_for`]. `[` and `]` cannot appear in an interface name, and
/// `FrameSource::from_source_name` only special-cases a `uprobe:` prefix, so a
/// qualified name still classifies as wire-captured.
pub(crate) fn fanout_source_name(device: &str, socket_index: Option<usize>) -> String {
    match socket_index {
        Some(i) => format!("{device}[{i}]"),
        None => device.to_string(),
    }
}

/// Group id for this process.
///
/// Derived from the pid so two sipnab instances capturing the same interface do
/// not land in one group and split each other's traffic. `0` is a legal group
/// id but is also what an uninitialized value looks like, so it is mapped away.
pub(crate) fn fanout_group_id() -> u16 {
    let pid = std::process::id() as u16;
    if pid == 0 { 0xA1B2 } else { pid }
}

/// Capture from `device` across `sockets` kernel-fanned sockets.
///
/// Every socket feeds the SAME `tx`, so this widens capture only — the
/// processing loop, the stores and the sweep are untouched. See
/// [`crate::capture::fanout`] for why that boundary matters.
///
/// Falls back to a single socket, with a warning naming the reason, when the
/// platform has no `PACKET_FANOUT` or the kernel refuses the probe. The probe
/// exists so the refusal is discovered once, on a throwaway handle, rather than
/// by N capture threads each having to decide what to do about it.
pub fn capture_live_fanout(
    device: &str,
    config: &CaptureConfig,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    sockets: usize,
    reconfigure: Option<ReconfigureHandle>,
) -> Result<()> {
    let group = match plan_fanout(sockets) {
        FanoutPlan::Solo(reason) => {
            if sockets > 1 {
                tracing::warn!(
                    "'{device}': capturing on one socket ({reason}); \
                     --cores {sockets} does not widen a live capture here."
                );
            }
            return capture_live(device, config, tx, ready_tx, reconfigure);
        }
        FanoutPlan::Group(_) => fanout_group_id(),
    };

    // Probe on a throwaway handle before committing N threads. A kernel that
    // refuses PACKET_FANOUT refuses it for every socket, and discovering that
    // once is cheaper — and far easier to report — than N threads each failing
    // separately after the ready signal has already been sent.
    if let Err(failure) = probe_fanout(device, config, group) {
        tracing::warn!("{}", fanout_fallback_warning(device, &failure));
        return capture_live(device, config, tx, ready_tx, reconfigure);
    }

    announce_fanout(device, config.buffer_mb, sockets, group);
    let handles = spawn_fanout_sockets(
        FanoutSocket {
            device,
            config,
            tx: &tx,
            ready_tx: ready_tx.as_ref(),
            reconfigure: reconfigure.as_ref(),
            group,
        },
        sockets,
    )?;
    // Each socket thread started with this thread's sets and opens its own
    // device; this one only waits for them.
    crate::privilege::shed_thread_capabilities_or_warn(&format!("capture '{device}'"));
    first_thread_error(handles)
}

/// What every socket of one fanout group is opened with.
struct FanoutSocket<'a> {
    /// The device every socket captures on.
    device: &'a str,
    /// The capture configuration every socket shares.
    config: &'a CaptureConfig,
    /// The one channel every socket feeds.
    tx: &'a PacketTx,
    /// The caller's readiness handshake, answered by the first socket only.
    ready_tx: Option<&'a crossbeam_channel::Sender<Result<(), String>>>,
    /// The runtime filter control every socket polls.
    reconfigure: Option<&'a ReconfigureHandle>,
    /// The `PACKET_FANOUT` group every socket joins.
    group: u16,
}

/// Log how many sockets a fanout capture opens and the ring they total.
///
/// -B is PER HANDLE, so N sockets ask the kernel for N rings of that size.
/// Say the total out loud rather than letting a flag that allocated one
/// buffer yesterday quietly allocate several today: at the 64 MiB default,
/// `--cores 8` is half a gigabyte of locked ring, and the operator who set
/// -B did not agree to a multiplier.
///
/// Whether N should DIVIDE the request instead is a live design question
/// (see docs/design/live-fanout.md) and is deliberately not decided here —
/// dividing silently shrinks a buffer an operator sized on purpose, which is
/// the same class of surprise in the other direction.
fn announce_fanout(device: &str, buffer_mb: u32, sockets: usize, group: u16) {
    let total_ring_mb = u64::from(buffer_mb) * sockets as u64;
    tracing::info!(
        "'{device}': capturing on {sockets} sockets, fanout group {group}; \
         -B {buffer_mb} MiB is per socket, so ~{total_ring_mb} MiB of ring in total. \
         This widens CAPTURE only — processing stays on one thread, so this is \
         not {sockets} cores of analysis",
    );
}

/// Start one capture thread per socket of the group.
fn spawn_fanout_sockets(
    shared: FanoutSocket<'_>,
    sockets: usize,
) -> Result<Vec<std::thread::JoinHandle<Result<()>>>> {
    let mut handles = Vec::with_capacity(sockets);
    for index in 0..sockets {
        let device = shared.device.to_string();
        let config = shared.config.clone();
        let tx = shared.tx.clone();
        // Only the first socket answers the readiness handshake. N answers to a
        // one-shot channel would leave the caller's meaning of "ready" up to
        // whichever thread won.
        let ready = if index == 0 {
            shared.ready_tx.cloned()
        } else {
            None
        };
        // Every socket polls the same shared control, so a runtime filter change
        // reaches all of them; each installs it on its own handle.
        let reconfigure = shared.reconfigure.cloned();
        let group = shared.group;
        handles.push(
            std::thread::Builder::new()
                .name(format!("capture-{device}-{index}"))
                .spawn(move || {
                    capture_live_group(
                        &device,
                        &config,
                        tx,
                        ready,
                        Some(group),
                        Some(index),
                        reconfigure,
                    )
                })?,
        );
    }
    Ok(handles)
}

/// Join every capture thread, and return the first error any of them
/// reported. A panicked thread counts as an error, in join order.
fn first_thread_error(handles: Vec<std::thread::JoinHandle<Result<()>>>) -> Result<()> {
    let mut first_err = None;
    for handle in handles {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                first_err.get_or_insert(e);
            }
            Err(_) => {
                first_err.get_or_insert_with(|| anyhow::anyhow!("a capture thread panicked"));
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Why the fanout probe failed, which decides what the fallback may claim.
enum ProbeFailure {
    /// The device would not open, so nothing was asked of the kernel's fanout.
    #[cfg_attr(
        all(not(target_os = "linux"), not(test)),
        expect(dead_code, reason = "only the Linux probe opens a device")
    )]
    Open(anyhow::Error),
    /// The device opened and the kernel refused to join the group.
    Join(anyhow::Error),
}

/// The warning logged when a `--cores N` capture falls back to one socket.
///
/// Only a failed JOIN is the kernel refusing fanout. A failed open never got
/// that far -- a mistyped interface or a missing privilege -- and the single
/// socket tried next will hit the same failure and report it, so the warning
/// says the probe could not run rather than sending the operator to the kernel.
fn fanout_fallback_warning(device: &str, failure: &ProbeFailure) -> String {
    match failure {
        ProbeFailure::Open(e) => format!(
            "'{device}': could not open the device to probe PACKET_FANOUT ({e}); \
             trying one socket, which reports the same failure if it persists."
        ),
        ProbeFailure::Join(e) => format!(
            "'{device}': the kernel refused PACKET_FANOUT ({e}); capturing on \
             one socket. Live capture will not scale past a single core here."
        ),
    }
}

/// Open a handle, try to join `group`, and drop it. Answers "will this kernel
/// fan out on this device" without disturbing a real capture.
fn probe_fanout(device: &str, config: &CaptureConfig, group: u16) -> Result<(), ProbeFailure> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let cap = pcap::Capture::from_device(device)
            .and_then(|c| {
                c.promisc(config.promisc && device != "any")
                    .snaplen(config.snaplen as i32)
                    .timeout(read_timeout_ms(config.immediate_mode))
                    .open()
            })
            .map_err(|e| ProbeFailure::Open(e.into()))?;
        super::fanout::join_fanout_group(cap.as_raw_fd(), group)
            .map_err(|e| ProbeFailure::Join(anyhow::anyhow!("{e}")))?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (device, config, group);
        Err(ProbeFailure::Join(anyhow::anyhow!(
            "PACKET_FANOUT is Linux-only"
        )))
    }
}

/// Whether a capture-open failure is really "you lack the privilege".
///
/// One function, called from here and from the bootstrap, because the two used
/// to carry separate copies of this test and had already drifted: the
/// bootstrap checked `socket:` and this one did not.
///
/// `CAP_NET_RAW` is the case that matters and the one that was missing. Linux
/// libpcap reports an unprivileged live open as
///
/// ```text
/// Attempt to create packet socket failed - CAP_NET_RAW may be required
/// ```
///
/// which contains no form of "permission", no `EPERM`, and no `socket:`. So a
/// normal user on Linux -- the single most common way to meet this error --
/// fell through to the generic branch and was shown the device list instead of
/// the `--setup-caps` hint that exists precisely for them. The remedy was
/// already written; it was unreachable.
pub(crate) fn is_permission_error(msg: &str) -> bool {
    msg.contains("ermission")
        || msg.contains("EPERM")
        || msg.contains("Operation not permitted")
        || msg.contains("socket:")
        || msg.contains("CAP_NET_RAW")
}

/// The single-socket capture loop, optionally joined to a fanout group.
fn capture_live_group(
    device: &str,
    config: &CaptureConfig,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    fanout_group: Option<u16>,
    socket_index: Option<usize>,
    reconfigure: Option<ReconfigureHandle>,
) -> Result<()> {
    warn_if_buffer_clamped(config.buffer_mb);

    let (mut cap, granted_mb) = match open_with_buffer_ladder(device, config) {
        Ok(opened) => opened,
        Err(e) => {
            return Err(report_not_ready(
                ready_tx.as_ref(),
                anyhow::anyhow!(open_failure_message(&e)),
            ));
        }
    };

    if let Err(err) = install_initial_filter(&mut cap, config) {
        return Err(report_not_ready(ready_tx.as_ref(), err));
    }

    // Put the handle into non-blocking mode. The capture loop drives its own
    // liveness by polling the fd (see `wait_readable`), so individual reads
    // must never block — otherwise an idle interface would stall the loop and
    // `--duration` / Ctrl-C would not take effect until the next packet.
    #[cfg(unix)]
    let mut cap = match cap.setnonblock() {
        Ok(c) => c,
        Err(e) => {
            let err = anyhow::Error::new(e)
                .context(format!("Failed to set non-blocking mode on '{device}'"));
            return Err(report_not_ready(ready_tx.as_ref(), err));
        }
    };

    #[cfg(unix)]
    join_fanout_or_refuse(&cap, device, fanout_group)?;
    // The socket is open, in its group: reading from it needs no capability,
    // and this thread parses what arrives.
    crate::privilege::shed_thread_capabilities_or_warn(&format!("capture '{device}'"));

    // Signal that the capture device is open and ready.
    if let Some(ready) = ready_tx {
        let _ = ready.send(Ok(()));
    }

    let mut session = LiveSession {
        device,
        config,
        tx,
        reconfigure,
        link_type: cap.get_datalink().0,
        // Qualified by socket index under a fanout group, so this socket's
        // ordinals cannot name a sibling's frames. See `fanout_source_name`.
        interface_name: Some(crate::capture::packet::SourceName::interned(
            &fanout_source_name(device, socket_index),
        )),
        start: std::time::Instant::now(),
        count: 0,
        // This device's frame numbering, kept separately from `count` because the
        // two answer different questions: `count` is what `--count` and the summary
        // line bound, whereas the ordinal is half of a provenance pointer and
        // belongs to THIS source. Under `--multi-device` and under a `-d` + `-L`
        // composite several readers push into one channel, so one counter per
        // reader is what keeps each source's positions its own -- see
        // `FrameCounter`. `None` under `PACKET_FANOUT`, where several sockets share
        // this device name and no per-socket counter could number them without
        // collisions -- see `frame_counter_for`.
        frames: frame_counter_for(fanout_group),
        drops: DropTracker {
            last_stats: std::time::Instant::now(),
            prev_dropped: 0,
            prev_if_dropped: 0,
            granted_mb,
        },
        seen: 0,
        receiver_gone: false,
        unread: Unread::Exactly(0),
        // The generation of the last filter this socket installed at runtime. The
        // initial filter was applied at open (above); reconfigure only carries
        // CHANGES, so this starts at 0 (the control's resting generation).
        installed_filter_gen: 0,
        // Selectable fd for poll(2). On Linux this is the packet-socket fd and is
        // valid for the lifetime of the capture.
        #[cfg(unix)]
        poll_fd: {
            use std::os::unix::io::AsRawFd;
            cap.as_raw_fd()
        },
    };

    tracing::info!(
        "Capturing on '{device}' (link_type={}, snaplen={})",
        session.link_type,
        config.snaplen
    );

    // Some reads never come back on their own: libpcap's netmap module loops
    // inside `pcap_next_ex` until a frame arrives, so on a silent link the
    // checks at the top of this loop never run and SIGTERM was ignored (NM2).
    // The breaker watches the same rule from beside the loop and calls
    // `pcap_breakloop`, which returns the read as `NoMorePackets` below.
    // Dropped with this function, which joins its thread.
    let _breaker = {
        let handle = cap.breakloop_handle();
        let duration = config.duration;
        let start = session.start;
        // The meter, not the sender: a clone of that would hold the channel
        // open.
        let meter = session.tx.meter();
        meter.set_finishes_on_request();
        super::breaker::Breaker::spawn(
            format!("capture-stop:{device}"),
            move || {
                super::breaker::stop_due(
                    signals::shutdown_requested() || meter.finish_requested(),
                    start.elapsed(),
                    duration,
                )
            },
            move || handle.breakloop(),
            BREAKER_INTERVAL,
        )
    };

    session.run(&mut cap)?;
    session.finish(&mut cap);
    Ok(())
}

/// Warn that a `-B` request above [`MAX_BUFFER_MB`] is clamped, before the
/// open is attempted.
fn warn_if_buffer_clamped(buffer_mb: u32) {
    if buffer_mb > MAX_BUFFER_MB {
        tracing::warn!(
            "-B/--buffer {buffer_mb} MiB exceeds the {MAX_BUFFER_MB} MiB ceiling \
             (pcap_set_buffer_size takes a C int); capturing with \
             {MAX_BUFFER_MB} MiB instead.",
        );
    }
}

/// Open `device` with the requested ring, falling back to smaller ones if the
/// kernel will not give us that much. See `buffer_ladder`.
///
/// Returns the handle and the size the kernel actually granted, which is what
/// the drop warning has to quote. It is not `config.buffer_mb` whenever the
/// ladder stepped down.
fn open_with_buffer_ladder(
    device: &str,
    config: &CaptureConfig,
) -> Result<(pcap::Capture<pcap::Active>, u32)> {
    // Promiscuous mode is opt-out (`--no-promisc` / `config.promisc`). The "any"
    // pseudo-device on Linux does not support it regardless.
    let use_promisc = config.promisc && device != "any";
    let mut open_err = None;
    for (attempt, mb) in buffer_ladder(config.buffer_mb).into_iter().enumerate() {
        match open_device(device, config, use_promisc, mb) {
            Ok(cap) => {
                if attempt > 0 {
                    // Say so loudly. A silently-shrunk ring is a capture that
                    // will drop under load for a reason nobody can see, which
                    // is the whole failure mode the bigger default exists to
                    // prevent.
                    tracing::warn!(
                        "'{device}': the kernel refused a {} MiB capture buffer; \
                         capturing with {mb} MiB instead. This host will tolerate \
                         a smaller burst before dropping — watch the drop counters, \
                         and set -B/--buffer explicitly to pin a size.",
                        config.buffer_mb,
                    );
                }
                return Ok((cap, effective_buffer_mb(mb)));
            }
            Err(e) => open_err = Some(e),
        }
    }
    Err(open_err.unwrap_or_else(|| anyhow::anyhow!("Failed to open device '{device}'")))
}

/// Open and activate `device` with a ring of `mb` MiB.
fn open_device(
    device: &str,
    config: &CaptureConfig,
    use_promisc: bool,
    mb: u32,
) -> Result<pcap::Capture<pcap::Active>> {
    pcap::Capture::from_device(device)
        .with_context(|| format!("Failed to open device '{device}'"))
        .and_then(|inactive| {
            inactive
                .promisc(use_promisc)
                .snaplen(config.snaplen as i32)
                .buffer_size(buffer_size_bytes(mb))
                // Read timeout and immediate mode are one decision, not two.
                // On Linux, asking for immediate delivery makes libpcap
                // refuse TPACKET_V3 (a V3 block cannot be retired early), so
                // the interactive path runs on V2 — where the ring is carved
                // into snaplen-sized slots and a 64 MiB ring at snaplen 65535
                // holds about a thousand packets. Headless captures give up
                // immediate delivery to get V3's snaplen-independent ring,
                // and pay for it with a short block-retire timer instead of
                // the 100 ms one V3 would otherwise inherit. See
                // `read_timeout_ms` and `CaptureConfig::immediate_mode`.
                //
                // Neither choice touches how quickly the loop below reacts to
                // shutdown: the handle is non-blocking, so an empty ring
                // returns TimeoutExpired at once and the wait that follows is
                // sipnab's own bounded `poll()` on the capture fd. `--duration`
                // and Ctrl-C are answered within POLL_INTERVAL either way.
                .timeout(read_timeout_ms(config.immediate_mode))
                .immediate_mode(config.immediate_mode)
                .open()
                .with_context(|| format!("Failed to activate capture on '{device}'"))
        })
}

/// The message for a device that would not open.
///
/// Help a typo'd device name: append what actually exists (the
/// auto-detect path already does). Permission failures keep their
/// own dedicated hint in the bootstrap, so skip the list there.
fn open_failure_message(e: &anyhow::Error) -> String {
    let mut msg = format!("{e:#}");
    if !is_permission_error(&msg) {
        let devices = crate::capture::device::list_devices();
        if !devices.is_empty() {
            msg.push_str(&format!("\n  Available devices: {}", devices.join(", ")));
        }
    }
    msg
}

/// Install the `config` BPF filter on a freshly opened handle.
fn install_initial_filter(
    cap: &mut pcap::Capture<pcap::Active>,
    config: &CaptureConfig,
) -> Result<()> {
    if let Some(ref bpf) = config.bpf_filter
        && let Err(e) = cap.filter(bpf, true)
    {
        return Err(anyhow::Error::new(e).context(format!(
            "Failed to compile BPF filter: {bpf}{}",
            crate::capture::bpf_filter::positional_filter_hint(config.bpf_filter_positional)
                .map_or_else(String::new, |h| format!(". {h}"))
        )));
    }
    Ok(())
}

/// Answer the readiness handshake with `err`, then hand `err` back to return.
fn report_not_ready(
    ready_tx: Option<&crossbeam_channel::Sender<Result<(), String>>>,
    err: anyhow::Error,
) -> anyhow::Error {
    if let Some(ready) = ready_tx {
        let _ = ready.send(Err(format!("{err:#}")));
    }
    err
}

/// Join this socket to `fanout_group`, or refuse to capture on it.
///
/// Not gated on `target_os = "linux"`, deliberately.
///
/// `join_fanout_group` already carries the platform split: it is a real
/// setsockopt on Linux and a stub returning `Unsupported` elsewhere. Gating
/// the CALL as well duplicated that decision, and got it wrong — the cfg
/// covered the use of `fanout_group` but not the binding, so on macOS the
/// parameter was unused and `-D warnings` failed the build. Twice.
///
/// Keeping one platform decision in one place makes that mistake
/// unrepresentable: the parameter is read on every unix target, so it cannot
/// become unused on one of them. The `bail!` is unreachable off Linux
/// because `plan_fanout` returns `Solo` there, so `fanout_group` is `None`.
/// A FAILURE HERE IS FATAL TO THIS SOCKET, deliberately. An ungrouped socket
/// on the same interface does not capture a share of the traffic — it
/// captures ALL of it. Falling back to "carry on without the group" would
/// therefore feed the channel a duplicate of every packet for each socket
/// that failed, and duplicated RTP is not a degraded reading: it doubles
/// octet counts and reports a stream at twice its codec's rate. Refusing to
/// capture is the honest outcome; the caller probes before committing (see
/// `capture_live_fanout`) so this is the unexpected path, not the normal one.
#[cfg(unix)]
fn join_fanout_or_refuse(
    cap: &pcap::Capture<pcap::Active>,
    device: &str,
    fanout_group: Option<u16>,
) -> Result<()> {
    if let Some(group) = fanout_group {
        use std::os::unix::io::AsRawFd;
        if let Err(e) = super::fanout::join_fanout_group(cap.as_raw_fd(), group) {
            anyhow::bail!(
                "'{device}': could not join PACKET_FANOUT group {group}: {e}. \
                 Refusing to capture on this socket rather than duplicate every \
                 packet the other sockets in the group already carry."
            );
        }
        tracing::debug!("'{device}': joined PACKET_FANOUT group {group}");
    }
    Ok(())
}

/// Kernel/interface drop accounting. libpcap's counters are cumulative per
/// handle, so the loop keeps the previous reading and folds the delta into
/// the process-global totals — see `fold_stats`.
struct DropTracker {
    /// When the counters were last read.
    last_stats: std::time::Instant,
    /// The handle's cumulative kernel-buffer drop count at the last reading.
    prev_dropped: u32,
    /// The handle's cumulative interface drop count at the last reading.
    prev_if_dropped: u32,
    /// The size the kernel actually granted, which is what the drop warning has
    /// to quote. It is not `config.buffer_mb` whenever the ladder stepped down.
    granted_mb: u32,
}

impl DropTracker {
    /// Fold one reading of the handle's counters into the process totals.
    fn fold(&mut self, device: &str, stat: &pcap::Stat) {
        fold_stats(
            device,
            stat,
            self.granted_mb,
            &mut self.prev_dropped,
            &mut self.prev_if_dropped,
        );
    }
}

/// What a read loop does after one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadStep {
    /// Go round again.
    Continue,
    /// Leave the loop; the capture ends normally.
    Stop,
}

/// One socket's read loop: what it stamps on each frame, where it sends it,
/// and what it counts while it runs.
struct LiveSession<'a> {
    /// The device name, for log lines.
    device: &'a str,
    /// Count and duration limits, and the snaplen.
    config: &'a CaptureConfig,
    /// The channel every captured packet is sent on.
    tx: PacketTx,
    /// The runtime filter control, when one was given.
    reconfigure: Option<ReconfigureHandle>,
    /// The handle's link type, stamped on every packet.
    link_type: i32,
    /// The source name stamped on every packet, interned once for the
    /// socket so the per-packet stamp neither allocates nor shares a refcount.
    interface_name: Option<crate::capture::packet::SourceName>,
    /// When the capture started, for `--duration`.
    start: std::time::Instant,
    /// Packets sent so far.
    count: u64,
    /// This source's frame numbering; see where the session is built.
    frames: Option<crate::capture::packet::FrameCounter>,
    /// Kernel and interface drop accounting.
    drops: DropTracker,
    /// The generation of the last filter this socket installed at runtime.
    installed_filter_gen: u64,
    /// Packets libpcap handed over, sent on or not, wrapping as its own
    /// counters do.
    seen: u32,
    /// Set when the receiver went away before this loop ended.
    receiver_gone: bool,
    /// What the end of the loop left in the capture buffer.
    unread: Unread,
    /// The capture fd `wait_readable` polls.
    #[cfg(unix)]
    poll_fd: std::os::unix::io::RawFd,
}

impl LiveSession<'_> {
    /// Read until a stop, a limit, a dropped receiver or a fatal read error.
    fn run(&mut self, cap: &mut pcap::Capture<pcap::Active>) -> Result<()> {
        loop {
            self.poll_drop_stats(cap);

            if self.stop_requested() {
                return self.drain(cap);
            }

            // Install a runtime filter change if one is pending. The poll is a cheap
            // atomic load on the common (unchanged) path; only a real change locks,
            // compiles, and calls `pcap_setfilter` on this socket's handle.
            if let Some(ref handle) = self.reconfigure {
                self.installed_filter_gen = apply_pending(cap, handle, self.installed_filter_gen);
            }

            if self.count_limit_reached() {
                break;
            }

            if self.read_step(cap)? == ReadStep::Stop {
                break;
            }
        }
        if self.receiver_gone {
            self.count_unread(cap, Utc::now());
        }
        Ok(())
    }

    /// Let nothing more into the capture buffer, so what is in it is what was
    /// captured before the stop. `false` where the platform or the capture
    /// backend cannot.
    fn freeze(&self) -> bool {
        #[cfg(target_os = "linux")]
        return reject_all(self.poll_fd);
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// How many packets libpcap should have handed over since the capture
    /// began, by the kernel's count, wrapping. Only an upper bound: libpcap
    /// skips one copy of every loopback packet, and what a filter rejects in
    /// user space, without saying so.
    fn passed_to_buffer(&mut self, cap: &mut pcap::Capture<pcap::Active>) -> Option<u32> {
        let stat = cap.stats().ok()?;
        self.drops.fold(self.device, &stat);
        Some(stat.received.wrapping_sub(stat.dropped))
    }

    /// Send on everything captured before the stop, for at most
    /// [`DRAIN_LIMIT`], or until a second stop signal. What is then left is
    /// counted.
    ///
    /// The stop used to leave the loop at once. Up to a block of packets the
    /// kernel had not handed over, and every one it had, went unread, and the
    /// closing line still said `no drops`.
    fn drain(&mut self, cap: &mut pcap::Capture<pcap::Active>) -> Result<()> {
        let ends_at = Utc::now() + STOP_GRACE;
        let began = std::time::Instant::now();
        // Set once the grace is over: from then on an empty buffer is the end.
        let mut quiet: Option<Quiet> = None;
        loop {
            // Read before the packet is: see `Quiet::is_empty`.
            let now = std::time::Instant::now();
            if signals::stop_insisted() || now.duration_since(began) >= DRAIN_LIMIT {
                self.count_unread(cap, ends_at);
                return Ok(());
            }
            if quiet.is_none() && now.duration_since(began) >= STOP_GRACE {
                quiet = Some(Quiet::new(self.freeze(), now));
            }
            let read = match super::next_ex::next_packet(cap) {
                Ok(None) => {
                    self.seen = self.seen.wrapping_add(1);
                    continue;
                }
                Ok(Some(pkt)) => {
                    // A buffer that could not be frozen goes on filling: its
                    // first packet from after the stop ends the drain.
                    if quiet.as_ref().is_some_and(|q| !q.frozen)
                        && pcap_ts_to_chrono(pkt.header.ts) > ends_at
                    {
                        return Ok(());
                    }
                    if self.deliver(&pkt) == ReadStep::Stop {
                        self.count_unread(cap, ends_at);
                        return Ok(());
                    }
                    if let Some(q) = quiet.as_mut() {
                        // Now, not at the read: a full queue can have held the
                        // packet for longer than the buffer has to stay empty.
                        q.packet_done(std::time::Instant::now());
                    }
                    continue;
                }
                Err(e) => EmptyRead::of(e).map_err(|e| {
                    tracing::error!("Capture error on '{}': {e}", self.device);
                    anyhow::Error::new(e).context("Fatal capture error")
                })?,
            };
            if self.buffer_is_empty(cap, quiet.as_mut(), read, now) {
                return Ok(());
            }
            #[cfg(unix)]
            if read == EmptyRead::Timeout {
                self.wait_for_ring(DRAIN_POLL)?;
            }
        }
    }

    /// Whether a read that brought nothing says the buffer is empty for good;
    /// never while `quiet` is `None`, before the grace is over.
    fn buffer_is_empty(
        &mut self,
        cap: &mut pcap::Capture<pcap::Active>,
        quiet: Option<&mut Quiet>,
        read: EmptyRead,
        now: std::time::Instant,
    ) -> bool {
        let Some(quiet) = quiet else {
            return false;
        };
        // Asked again at each empty read: a packet another processor was
        // taking in when the filter went on is counted a moment later.
        let expected = if quiet.counts_final(now) {
            self.passed_to_buffer(cap)
        } else {
            None
        };
        quiet.is_empty(read, now, expected, self.seen)
    }

    /// Count what is still in the capture buffer without sending it, for at
    /// most [`COUNT_LIMIT`]. A packet from after `ends_at` is not part of it.
    fn count_unread(&mut self, cap: &mut pcap::Capture<pcap::Active>, ends_at: DateTime<Utc>) {
        let began = std::time::Instant::now();
        let mut quiet = Quiet::new(self.freeze(), began);
        let mut unread: u64 = 0;
        self.unread = loop {
            let now = std::time::Instant::now();
            if now.duration_since(began) >= COUNT_LIMIT {
                break Unread::OrMore(unread);
            }
            let read = match super::next_ex::next_packet(cap) {
                Ok(None) => {
                    self.seen = self.seen.wrapping_add(1);
                    continue;
                }
                Ok(Some(pkt)) => {
                    if !quiet.frozen && pcap_ts_to_chrono(pkt.header.ts) > ends_at {
                        break Unread::Exactly(unread);
                    }
                    self.seen = self.seen.wrapping_add(1);
                    unread += 1;
                    quiet.packet_done(now);
                    continue;
                }
                Err(e) => match EmptyRead::of(e) {
                    Ok(read) => read,
                    Err(_) => break Unread::OrMore(unread),
                },
            };
            if self.buffer_is_empty(cap, Some(&mut quiet), read, now) {
                break Unread::Exactly(unread);
            }
            #[cfg(unix)]
            if read == EmptyRead::Timeout && self.wait_for_ring(DRAIN_POLL).is_err() {
                break Unread::OrMore(unread);
            }
        };
    }

    /// Ask libpcap what the kernel threw away. On a timer rather than per
    /// packet: `pcap_stats` is a syscall, and a capture that polls it per
    /// packet spends more time measuring loss than avoiding it.
    #[inline]
    fn poll_drop_stats(&mut self, cap: &mut pcap::Capture<pcap::Active>) {
        if self.drops.last_stats.elapsed() < STATS_INTERVAL {
            return;
        }
        self.drops.last_stats = std::time::Instant::now();
        match cap.stats() {
            Ok(stat) => self.drops.fold(self.device, &stat),
            // Not fatal: some capture backends do not implement stats. The
            // capture is still good; only the loss visibility is missing.
            Err(e) => tracing::debug!("pcap_stats unavailable on '{}': {e}", self.device),
        }
    }

    /// Whether shutdown was requested or `--duration` has run out.
    #[inline]
    fn stop_requested(&self) -> bool {
        let stop = super::breaker::stop_due(
            signals::shutdown_requested() || self.tx.finish_requested(),
            self.start.elapsed(),
            self.config.duration,
        );
        if stop {
            tracing::debug!("Stop requested or --duration reached, stopping live capture");
        }
        stop
    }

    /// Whether `--count` packets have been sent.
    #[inline]
    fn count_limit_reached(&self) -> bool {
        count_limit_reached(self.config.count, self.count)
    }

    /// Read one frame and act on what the read returned.
    ///
    /// Read FIRST, poll only when the ring is dry.
    ///
    /// This loop used to `poll()` before every `next_packet()`, which cost a
    /// syscall per packet — at the rates this tool benchmarks at, millions
    /// per second — and bought nothing whenever the ring already held data,
    /// which on a busy link is essentially always. libpcap's Linux capture
    /// is a memory-mapped TPACKET ring: draining it is userspace pointer
    /// work, and `poll()` is only needed once it is empty.
    ///
    /// So the wait moved into the `TimeoutExpired` arm, which is exactly the
    /// "nothing available" signal. Idle behavior is unchanged — a quiet link
    /// still blocks up to POLL_INTERVAL and then re-checks
    /// shutdown/count/duration at the top — so `--duration` and Ctrl-C stay
    /// as responsive as before. A busy link now makes zero poll syscalls.
    ///
    /// The read goes through `next_ex::next_packet`, not the crate's
    /// `Capture::next_packet`: libpcap's netmap module reports a frame its
    /// filter rejected as a successful read with no data, and the crate
    /// turns that into a slice over address 0 (NM1). `Ok(None)` is that
    /// read. The frame is already gone, so the loop simply reads again.
    #[inline]
    fn read_step(&mut self, cap: &mut pcap::Capture<pcap::Active>) -> Result<ReadStep> {
        match super::next_ex::next_packet(cap) {
            Ok(None) => {
                self.seen = self.seen.wrapping_add(1);
                Ok(ReadStep::Continue)
            }
            Ok(Some(pkt)) => Ok(self.deliver(&pkt)),
            Err(pcap::Error::TimeoutExpired) => {
                // The ring is empty. Block here — bounded, so the loop still
                // re-checks shutdown/count/duration roughly every
                // POLL_INTERVAL on a completely idle link.
                #[cfg(unix)]
                self.wait_for_ring(POLL_INTERVAL)?;
                Ok(ReadStep::Continue)
            }
            // The breaker's `pcap_breakloop` (see `_breaker` in
            // `capture_live_group`): a stop is due, and the top of the loop
            // takes it.
            Err(pcap::Error::NoMorePackets) => {
                tracing::debug!("Read on '{}' broken off for a stop", self.device);
                Ok(ReadStep::Continue)
            }
            Err(e) => {
                tracing::error!("Capture error on '{}': {e}", self.device);
                // pcap errors on live devices are generally fatal
                Err(e).context("Fatal capture error")
            }
        }
    }

    /// Stamp one captured frame and send it. `Stop` when the receiver is gone.
    #[inline]
    fn deliver(&mut self, pkt: &pcap::Packet<'_>) -> ReadStep {
        self.seen = self.seen.wrapping_add(1);
        let ts = pcap_ts_to_chrono(pkt.header.ts);
        // The copy is the one allocation per frame: the ring slot is reused
        // as soon as this read returns, so the bytes cannot be borrowed.
        let mut packet = Packet::with_source(
            ts,
            pkt.data.to_vec(),
            pkt.header.caplen as usize,
            pkt.header.len as usize,
            self.interface_name.clone(),
            self.link_type,
        );
        // Stamped beside the source name, because those two together
        // are what make the frame nameable, and BEFORE the send: once
        // the packet is on the channel this thread cannot amend it,
        // and a consumer inferring position from arrival order would
        // be wrong the moment the other member of a composite
        // interleaves its own packets.
        packet.origin = self
            .frames
            .as_mut()
            .map(crate::capture::packet::FrameCounter::next_origin);

        if self.tx.send(packet).is_err() {
            tracing::debug!("Receiver dropped, stopping live capture");
            self.receiver_gone = true;
            return ReadStep::Stop;
        }

        self.count += 1;
        ReadStep::Continue
    }

    /// Wait, bounded by `timeout`, for the capture fd to become readable.
    #[cfg(unix)]
    fn wait_for_ring(&self, timeout: std::time::Duration) -> Result<()> {
        match wait_readable(self.poll_fd, timeout) {
            Ok(WaitResult::Readable) | Ok(WaitResult::TimedOut) => Ok(()),
            Err(e) => {
                tracing::error!("poll on capture fd for '{}' failed: {e}", self.device);
                Err(e).context("Fatal capture error while polling capture fd")
            }
        }
    }

    /// Take the final drop reading and report how this source ended. The
    /// closing line is the receiver's to log ([`log_capture_end`]): only it
    /// knows what became of the packets sent.
    ///
    /// Final reading, so drops in the last STATS_INTERVAL are not lost — on a
    /// short `--duration` run that window is most of the capture.
    fn finish(&mut self, cap: &mut pcap::Capture<pcap::Active>) {
        if let Ok(stat) = cap.stats() {
            self.drops.fold(self.device, &stat);
        }
        self.tx.meter().note_source_end(SourceEnd {
            device: self.device.to_string(),
            read: self.count,
            unread: self.unread,
        });
    }
}

/// How long a drain waits on an empty buffer before it looks again, and how
/// long after a freeze the kernel's own count is taken as final.
const DRAIN_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// A read that brought no packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyRead {
    /// Nothing was in the buffer.
    Timeout,
    /// `pcap_breakloop` ended the read. libpcap looks at its break flag before
    /// it looks at the buffer, so this says nothing about the buffer.
    Broken,
}

impl EmptyRead {
    /// The empty read `e` stands for, or `e` itself when it is a real error.
    fn of(e: pcap::Error) -> Result<Self, pcap::Error> {
        match e {
            pcap::Error::TimeoutExpired => Ok(Self::Timeout),
            pcap::Error::NoMorePackets => Ok(Self::Broken),
            e => Err(e),
        }
    }
}

/// Decides when the capture buffer of a stopped capture holds nothing more
/// from before the stop.
struct Quiet {
    /// Whether nothing new gets into the buffer.
    frozen: bool,
    /// When the buffer was frozen, or that was tried.
    from: std::time::Instant,
    /// When the last packet was done with, at first `from`.
    since: std::time::Instant,
    /// Broken reads since the last packet or empty read.
    breaks: u32,
}

impl Quiet {
    /// A buffer frozen, or not, at `now`.
    fn new(frozen: bool, now: std::time::Instant) -> Self {
        Self {
            frozen,
            from: now,
            since: now,
            breaks: 0,
        }
    }

    /// A packet was read and, at `now`, sent on.
    fn packet_done(&mut self, now: std::time::Instant) {
        self.since = now;
        self.breaks = 0;
    }

    /// Whether the kernel's count of what it put in the buffer is final.
    fn counts_final(&self, now: std::time::Instant) -> bool {
        self.frozen && now.duration_since(self.from) >= DRAIN_POLL
    }

    /// Whether `read` shows the buffer empty for good. `now` is a time before
    /// the read: one after it would count a pause of this thread as time the
    /// buffer was seen empty.
    ///
    /// Empty is when every packet the kernel put in was `seen`, or when it has
    /// been so for [`DRAIN_SETTLE`]. The two counts do not always meet: the
    /// loopback device counts each packet twice. Only equal counts say
    /// anything, since both wrap.
    ///
    /// A broken read counts only where the buffer cannot be frozen, which is
    /// where a read may block (netmap) and never report an empty buffer, and
    /// only when the read before it was broken too: two of them are a whole
    /// breaker interval in which no packet came.
    fn is_empty(
        &mut self,
        read: EmptyRead,
        now: std::time::Instant,
        expected: Option<u32>,
        seen: u32,
    ) -> bool {
        let settled = now.saturating_duration_since(self.since) >= DRAIN_SETTLE;
        match read {
            EmptyRead::Timeout => {
                self.breaks = 0;
                settled || expected == Some(seen)
            }
            EmptyRead::Broken => {
                self.breaks += 1;
                !self.frozen && self.breaks >= 2 && settled
            }
        }
    }
}

/// Attach a filter that accepts nothing to the socket `fd`: what it already
/// holds stays readable. On a capture socket this goes past libpcap, which
/// would also apply the filter to the packets already captured.
#[cfg(target_os = "linux")]
pub(crate) fn reject_all(fd: std::os::unix::io::RawFd) -> bool {
    // `BPF_RET | BPF_K` with 0: keep no byte of any packet.
    let mut ret = libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let prog = libc::sock_fprog {
        len: 1,
        filter: &mut ret,
    };
    // SAFETY: `prog` points at one valid instruction for the length of the
    // call, which copies it; the size is that of the structure passed.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            std::ptr::from_ref(&prog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        ) == 0
    }
}

/// Whether `count` packets sent reach the `--count` `limit`, logging the stop
/// when they do. One rule for the live and the file readers.
#[inline]
pub(super) fn count_limit_reached(limit: Option<u64>, count: u64) -> bool {
    match limit {
        Some(max_count) if count >= max_count => {
            tracing::debug!("Reached packet count limit ({max_count})");
            true
        }
        _ => false,
    }
}

/// Log the line that closes each live capture, once the receiver knows what
/// became of every packet: `lost` is what did not get from libpcap to the
/// output, `None` when nothing was lost.
///
/// `no drops` covers the whole way from the interface to the output file. It
/// used to be said by the capture thread, which knows libpcap's counters and
/// nothing of the packets a stop left behind it.
pub(crate) fn log_capture_end(ends: &[SourceEnd], lost: Option<&str>) {
    for end in ends {
        log_capture_summary(&end.device, end.read, kernel_drop_counts(), lost.is_some());
    }
    if let Some(lost) = lost {
        tracing::warn!("Captured packets were lost — THIS CAPTURE IS INCOMPLETE: {lost}");
    }
}

/// Log the line that closes a live capture: a warning when anything was
/// dropped, since the analysis is then incomplete, otherwise an info line,
/// which says `no drops` unless packets were `lost` behind libpcap.
fn log_capture_summary(device: &str, count: u64, (dropped, if_dropped): (u64, u64), lost: bool) {
    if dropped > 0 || if_dropped > 0 {
        tracing::warn!(
            "Live capture on '{device}' finished: {count} packets captured, \
             but {dropped} dropped by the kernel buffer and {if_dropped} by \
             the interface — THIS ANALYSIS IS INCOMPLETE"
        );
    } else if lost {
        tracing::info!("Live capture on '{device}' finished: {count} packets");
    } else {
        tracing::info!("Live capture on '{device}' finished: {count} packets, no drops");
    }
}

/// Largest capture buffer accepted, in MiB.
///
/// `pcap_set_buffer_size` takes a C `int`, so the byte count must fit in
/// `i32`: 2047 MiB is the last whole MiB that does. Anything larger is clamped
/// rather than allowed to wrap — `--buffer 2148` used to compute
/// `2_148_000_000` and hand libpcap **-2_146_967_296**, and `--buffer 5000`
/// overflowed `u32` before it even got that far.
const MAX_BUFFER_MB: u32 = 2047;

/// Convert a buffer size in MiB to the byte count libpcap wants.
///
/// Two things this gets right that the previous inline `mb * 1_000_000` did
/// not:
///
/// **The unit.** The field, the `-B` help text and the docs all say *MiB*, and
/// the old expression used decimal megabytes — so `--buffer 64` quietly asked
/// for 61.04 MiB. A multiplier of 1 MiB makes the number mean what every
/// surface says it means.
///
/// **Page alignment, for free.** A MiB multiplier makes every result a whole
/// multiple of 4 KiB, 16 KiB *and* 64 KiB pages, which matters because aarch64
/// server kernels are commonly built with 64 KiB pages: 64,000,000 is not a
/// multiple of 65,536, while 67,108,864 is exactly 1024 of them. libpcap
/// normalizes the request internally (it divides by the frame size to get
/// `tp_frame_nr`, and the kernel allocates the ring in page-multiple blocks),
/// so this is not a correctness fix — but handing the allocator a
/// page-multiple avoids rounding a slot's worth of ring away for nothing.
///
/// Saturating throughout, and clamped to [`MAX_BUFFER_MB`], so no input can
/// produce a negative or wrapped size.
fn buffer_size_bytes(mb: u32) -> i32 {
    let bytes = u64::from(effective_buffer_mb(mb)).saturating_mul(1024 * 1024);
    i32::try_from(bytes).unwrap_or(i32::MAX)
}

/// The size actually asked of libpcap for a request of `mb`.
///
/// [`buffer_ladder`] does not clamp — it starts at what the operator asked for
/// — so above [`MAX_BUFFER_MB`] the requested figure and the effective one part
/// company. Both [`buffer_size_bytes`] and the size reported to the operator go
/// through here, so the number in the message is the number libpcap was given.
/// Reporting the raw request instead would tell someone who passed
/// `--buffer 5000` that they have a 5000 MiB ring, when they have 2047.
fn effective_buffer_mb(mb: u32) -> u32 {
    mb.min(MAX_BUFFER_MB)
}

/// Capture-buffer sizes to try, largest first, starting from `requested`.
///
/// A big default ring is the right call on the busy servers sipnab is aimed at,
/// but it must not turn a working capture into a failing one on a small host:
/// allocating tens of megabytes of kernel ring can fail with `ENOMEM` on
/// memory-constrained or heavily loaded systems, and "sipnab will not start"
/// is a far worse outcome than "sipnab captures with a smaller buffer".
///
/// So the open path walks this ladder and takes the first size the kernel
/// accepts, warning when that is not the size asked for. Each step halves,
/// down to a 2 MiB floor — libpcap's own historical default, and the last size
/// worth trying before concluding the failure is not about memory at all.
///
/// A `requested` at or below the floor yields just that one entry: an operator
/// who explicitly passed `-B 1` gets 1 MiB or a hard error, not a silent
/// promotion to something larger.
fn buffer_ladder(requested: u32) -> Vec<u32> {
    /// Smallest ring worth falling back to, in MiB.
    const FLOOR_MB: u32 = 2;
    let mut sizes = vec![requested.max(1)];
    let mut mb = requested;
    while mb > FLOOR_MB {
        mb /= 2;
        sizes.push(mb.max(FLOOR_MB));
    }
    sizes.dedup();
    sizes
}

/// Packets whose pcap timestamp could not be converted and were stamped
/// with the wall clock instead. A non-zero value means capture timing
/// analysis (PDD, delta times, call duration) is unreliable for this run.
pub static INVALID_PCAP_TIMESTAMPS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Packets the kernel discarded because the capture ring buffer was full
/// when they arrived — `ps_drop` / `Stat::dropped`.
///
/// **A non-zero value means the analysis is incomplete.** Dialogs will be
/// missing messages, streams will show loss that the wire did not have, and
/// every count sipnab reports is a floor rather than a total. This is the
/// number to raise `--buffer` against.
pub static KERNEL_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Packets dropped by the interface or its driver before libpcap saw them —
/// `ps_ifdrop` / `Stat::if_dropped`.
///
/// Distinct from [`KERNEL_DROPPED`] because the remedy is different: a bigger
/// ring buffer cannot recover these. They point at the NIC, the driver, or a
/// link that is simply faster than the host can accept.
pub static IFACE_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Set once the first drop is reported, so the operator is told immediately
/// and then left alone until the shutdown total.
static DROP_REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How often the capture loop asks libpcap for its drop counters.
///
/// `pcap_stats` is a syscall (a `getsockopt` on Linux), so it is polled on a
/// timer rather than per packet: at the rates this tool is benchmarked at,
/// per-packet polling would cost more than the capture.
const STATS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Kernel and interface drops so far, as `(kernel, interface)`.
///
/// Process-global and monotonic, summed across every capture device in a
/// `--multi-device` run.
#[must_use]
pub fn kernel_drop_counts() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (KERNEL_DROPPED.load(Relaxed), IFACE_DROPPED.load(Relaxed))
}

/// Fold one `pcap_stats` reading into the process-global drop counters.
///
/// libpcap's per-handle stats are **cumulative for the life of the handle**
/// (on Linux the kernel's `PACKET_STATISTICS` counter resets on read, and
/// libpcap accumulates it internally before returning), so this takes the
/// delta against the previous reading rather than storing the absolute value.
/// That is what makes the totals correct when several devices are capturing at
/// once: each device contributes its own increments to one shared total.
///
/// `prev_*` are updated in place to the values just read.
///
/// # Side effects
///
/// Adds to [`KERNEL_DROPPED`] / [`IFACE_DROPPED`] and, the first time either
/// goes non-zero, logs one `warn` naming the device — the operator needs to
/// know that the run is lossy while it is still running, not afterwards.
///
/// `buffer_mb` is the ring the kernel actually granted, not the one requested,
/// and the warning quotes it. It used to quote a hardcoded "default 2 MiB",
/// which was wrong from the moment [`DEFAULT_BUFFER_MB`] became 64: an operator
/// dropping packets at the default read that they were on a small buffer with
/// room to grow, when they were already 32x above the figure they were shown.
/// The size in use is both the number they need and the one that cannot drift.
fn fold_stats(
    device: &str,
    stat: &pcap::Stat,
    buffer_mb: u32,
    prev_dropped: &mut u32,
    prev_if: &mut u32,
) {
    use std::sync::atomic::Ordering::Relaxed;
    // Saturating: a handle that somehow reports a lower total than last time
    // (a driver quirk, or a counter wrap) must not underflow into a huge delta.
    let d_drop = u64::from(stat.dropped.saturating_sub(*prev_dropped));
    let d_if = u64::from(stat.if_dropped.saturating_sub(*prev_if));
    *prev_dropped = stat.dropped;
    *prev_if = stat.if_dropped;
    if d_drop == 0 && d_if == 0 {
        return;
    }
    KERNEL_DROPPED.fetch_add(d_drop, Relaxed);
    IFACE_DROPPED.fetch_add(d_if, Relaxed);
    if !DROP_REPORTED.swap(true, Relaxed) {
        tracing::warn!("{}", drop_warning(device, stat, buffer_mb));
    }
}

/// Build the first-drop warning.
///
/// Separate from [`fold_stats`] so it can be asserted on. `DROP_REPORTED` is a
/// process-global latch that fires once per run, so a test that drove the
/// warning through `fold_stats` would depend on being the first test to reach
/// it — which is to say it would pass or fail on test ordering. Returning the
/// string makes the operator-facing text checkable without touching the latch.
fn drop_warning(device: &str, stat: &pcap::Stat, buffer_mb: u32) -> String {
    format!(
        "PACKETS ARE BEING DROPPED on '{device}' (kernel buffer: {}, \
         interface/driver: {}). The analysis for this run is INCOMPLETE — \
         dialogs may be missing messages and RTP loss figures will overstate \
         what was on the wire. This run's kernel capture buffer is \
         {buffer_mb} MiB: raise it with -B/--buffer, narrow the capture with a \
         BPF filter, or reduce --snaplen. Interface drops are not fixed by a \
         bigger buffer; they point at the NIC or driver.",
        stat.dropped, stat.if_dropped,
    )
}

/// Convert a pcap `libc::timeval` to a chrono UTC datetime, by the rule in
/// [`capture_time`].
pub(crate) fn pcap_ts_to_chrono(ts: libc::timeval) -> DateTime<Utc> {
    capture_time(ts.tv_sec, ts.tv_usec, 1_000_000)
}

/// A record's capture time from its seconds and its fraction of a second,
/// `units_per_sec` fractions to the second (`1_000_000` for microseconds,
/// `1_000_000_000` for nanoseconds). Every reader converts through this one
/// rule, so a record means the same time whichever reader read it.
///
/// A corrupt time (out-of-range seconds, or a fraction outside
/// `0..units_per_sec`) falls back to the current wall clock — but loudly:
/// the event is counted in [`INVALID_PCAP_TIMESTAMPS`] and warned about
/// (rate-limited), because silently substituted timestamps corrupt every
/// downstream timing computation.
///
/// `sec` and `frac` take any integer that widens to `i64`: `time_t` and
/// `suseconds_t` are aliases whose width varies by target (`suseconds_t` is
/// `i32` on macOS), and a file's fields are `u32`.
pub(crate) fn capture_time(
    sec: impl Into<i64>,
    frac: impl Into<i64>,
    units_per_sec: i64,
) -> DateTime<Utc> {
    let (sec, frac) = (sec.into(), frac.into());
    let converted = if (0..units_per_sec).contains(&frac) {
        let nanos = frac * (1_000_000_000 / units_per_sec);
        u32::try_from(nanos)
            .ok()
            .and_then(|n| Utc.timestamp_opt(sec, n).single())
    } else {
        None
    };
    converted.unwrap_or_else(|| {
        let n = INVALID_PCAP_TIMESTAMPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if n == 1 || n.is_multiple_of(10_000) {
            tracing::warn!(
                "invalid pcap timestamp (seconds={sec}, fraction={frac} of {units_per_sec}); \
                 stamping packet with current time ({n} occurrence(s) so far) — \
                 timing analysis for this capture is unreliable"
            );
        }
        Utc::now()
    })
}

/// Tests for live-capture support code: device-open error messages, poll
/// timeout conversion, bounded fd waits, and timestamp hardening.
#[cfg(test)]
mod fanout_plan_tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The live loop reads through `next_ex::next_packet`, never the `pcap`
    /// crate's `Capture::next_packet`, which builds a slice over address 0
    /// when libpcap's netmap module reports a filter-rejected frame as a read
    /// (NM1). No test can hand this loop a netmap device, so the wiring is
    /// pinned on the source: code lines only, comments stripped.
    #[test]
    fn the_live_loop_reads_through_the_delivery_checking_reader() -> Result<(), TestError> {
        let src = include_str!("live.rs");
        let body = src
            .split("#[cfg(test)]")
            .next()
            .ok_or("source has a body")?;
        let code: Vec<&str> = body
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect();
        let direct = code.iter().filter(|l| l.contains(".next_packet()")).count();
        let checked = code
            .iter()
            .filter(|l| l.contains("next_ex::next_packet(cap)"))
            .count();
        assert_eq!(
            (direct, checked),
            (0, 3),
            "the live capture loop, its drain and its count of what is left must \
             each read with next_ex::next_packet, and never call \
             Capture::next_packet directly"
        );
        Ok(())
    }

    /// NM2: libpcap's netmap read never returns on a silent link, so the loop's
    /// own stop checks never run. The loop has to start a `Breaker` on its
    /// handle, stop on the same rule the breaker uses, and take the broken
    /// read (`NoMorePackets`) back to that rule rather than as a fatal error. No test can
    /// hand this loop a netmap device, so the wiring is pinned on the source
    /// and the behavior on the lab (see `capture::breaker`).
    #[test]
    fn the_live_loop_can_be_broken_out_of_a_read_that_never_returns() -> Result<(), TestError> {
        let src = include_str!("live.rs");
        let body = src
            .split("#[cfg(test)]")
            .next()
            .ok_or("source has a body")?;
        let code: String = body
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let group = code
            .split("fn capture_live_group(")
            .nth(1)
            .ok_or("capture_live_group exists")?;
        assert!(
            group.contains("breaker::Breaker::spawn(") && group.contains("cap.breakloop_handle()"),
            "capture_live_group must start a Breaker on its own pcap handle"
        );
        assert_eq!(
            group.matches("breaker::stop_due(").count(),
            2,
            "the loop and its breaker must both stop on breaker::stop_due, one rule"
        );
        let arm = group
            .split("Err(pcap::Error::NoMorePackets) =>")
            .nth(1)
            .ok_or("the loop must handle NoMorePackets, the broken read, itself")?;
        let arm = arm.split("Err(").next().unwrap_or("");
        assert!(
            arm.contains("Ok(ReadStep::Continue)") && !arm.contains("return Err"),
            "a broken read must go back to the stop check, not end in an error"
        );
        assert!(
            group.contains("if self.stop_requested() {\n                return self.drain(cap);"),
            "a stop must drain what was captured before it"
        );
        Ok(())
    }

    /// One socket is not a fanout group, and asking for zero is the same
    /// request. Both take the ordinary single-socket path — never a group of
    /// one, which costs a setsockopt and buys nothing.
    #[test]
    fn one_or_zero_sockets_capture_solo() {
        assert!(matches!(plan_fanout(0), FanoutPlan::Solo(_)));
        assert!(matches!(plan_fanout(1), FanoutPlan::Solo(_)));
    }

    /// Every "do not fan out" answer carries a reason, because it is reported
    /// to an operator who asked for N cores and is getting one. "It did not
    /// work" is not something they can act on.
    #[test]
    fn every_solo_answer_explains_itself() -> Result<(), TestError> {
        for n in [0, 1] {
            match plan_fanout(n) {
                FanoutPlan::Solo(reason) => assert!(
                    !reason.is_empty(),
                    "a solo decision must say why, sockets={n}"
                ),
                FanoutPlan::Group(_) => {
                    return Err(format!("{n} sockets must not form a group").into());
                }
            }
        }
        Ok(())
    }

    /// On Linux a real request becomes a group of exactly that size; off Linux
    /// it degrades rather than failing the capture.
    #[test]
    fn a_real_request_becomes_a_group_on_linux_and_degrades_elsewhere() {
        let plan = plan_fanout(4);
        if cfg!(target_os = "linux") {
            assert_eq!(plan, FanoutPlan::Group(4));
        } else {
            assert!(
                matches!(plan, FanoutPlan::Solo(_)),
                "a platform without PACKET_FANOUT must capture, not refuse"
            );
        }
    }

    /// The group id is per-process. Two sipnab instances on one interface must
    /// not share a group, or each would receive a share of the other's traffic
    /// and both would under-report. Zero is avoided because it is also what an
    /// uninitialized value looks like.
    #[test]
    fn the_group_id_is_per_process_and_never_zero() {
        let id = fanout_group_id();
        assert_ne!(id, 0, "0 is indistinguishable from unset");
        assert_eq!(id, fanout_group_id(), "must be stable within a process");
        assert_eq!(
            id,
            std::process::id() as u16,
            "must be derived from the pid so instances do not collide"
        );
    }

    /// Every socket numbers its own frames, under a name no sibling shares.
    ///
    /// This replaces a rule that said the opposite: a grouped socket used to
    /// stamp NOTHING, because all of them shared the device name and a
    /// per-socket counter would mint several different `eth0#0`. That was
    /// right while the name was shared. It is wrong now the name carries the
    /// socket index, and the old assertion is inverted here rather than
    /// deleted so the reason stays visible: the collision lived in the NAME,
    /// never in the counter.
    ///
    /// Both directions. A rule that always refused would silently undo stage
    /// two for ordinary single-socket capture; one that always allowed would
    /// bring the duplicate pointers back.
    #[test]
    fn every_socket_numbers_its_own_frames_under_a_name_no_sibling_shares() -> Result<(), TestError>
    {
        let mut solo =
            frame_counter_for(None).ok_or("a lone socket owns its device's numbering")?;
        assert_eq!(solo.next_origin().ordinal, 0);
        assert_eq!(
            solo.next_origin().ordinal,
            1,
            "and it advances, or every stream would cite frame 0"
        );

        let mut grouped = frame_counter_for(Some(0xA1B2))
            .ok_or("a grouped socket numbers its own frames too, under its own name")?;
        assert_eq!(grouped.next_origin().ordinal, 0);

        // Both counters DO start at zero. That is safe only because the names
        // differ, which is the entire basis of the change.
        let names: std::collections::BTreeSet<String> = (0..4)
            .map(|i| fanout_source_name("eth0", Some(i)))
            .collect();
        assert_eq!(
            names.len(),
            4,
            "four sockets must produce four distinct source names; if any two \
             collapse, their identical ordinals name each other's frames"
        );
        assert!(
            !names.contains("eth0"),
            "a grouped socket must not stamp the bare device name, or it \
             collides with the ungrouped form"
        );
        assert_eq!(
            fanout_source_name("eth0", None),
            "eth0",
            "a lone socket keeps the plain device name -- the pointer is \
             operator-facing and it has nothing to disambiguate from"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A typo'd `-d <device>` used to fail with just "Failed to open device"
    /// — the auto-detect path lists the available devices, and the explicit
    /// path must too so the user can correct the name.
    #[test]
    fn open_failure_for_explicit_device_lists_available_devices() -> Result<(), TestError> {
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        let config = crate::capture::CaptureConfig::default();
        let result = capture_live("sipnab-no-such-dev0", &config, tx, Some(ready_tx), None);
        assert!(result.is_err(), "nonexistent device must fail");
        let err = ready_rx
            .try_recv()
            .map_err(|e| format!("ready channel must carry the error: {e:?}"))?
            .err()
            .ok_or("must be Err")?;
        assert!(
            err.contains("sipnab-no-such-dev0"),
            "names the device: {err}"
        );
        // Permission-flavored failures intentionally skip the device list
        // (the bootstrap shows its own --setup-caps hint instead). On macOS
        // an unprivileged open of a bogus device fails with exactly such an
        // error, so mirror the production predicate here.
        let is_permission = err.contains("ermission")
            || err.contains("EPERM")
            || err.contains("Operation not permitted");
        if !is_permission && !crate::capture::device::list_devices().is_empty() {
            assert!(
                err.contains("Available devices:"),
                "must list the real devices so the typo is correctable: {err}"
            );
        }
        Ok(())
    }

    /// The exact strings libpcap emits must classify as permission failures,
    /// so the caller reaches the `--setup-caps` hint rather than the device
    /// list.
    ///
    /// The first case is a real report from a CentOS 9 host: it named
    /// CAP_NET_RAW and still missed every clause of the old predicate.
    #[test]
    fn libpcap_privilege_messages_are_recognized_as_permission_failures() {
        for msg in [
            "Attempt to create packet socket failed - CAP_NET_RAW may be required",
            "socket: Operation not permitted",
            "You don't have permission to capture on that device",
            "(socket: Operation not permitted)",
        ] {
            assert!(
                is_permission_error(msg),
                "libpcap privilege failure not recognized, so the user is shown \
                 the device list instead of how to grant CAP_NET_RAW: {msg:?}"
            );
        }
    }

    /// A genuine typo must NOT be swallowed by the permission branch, or the
    /// device list that makes it correctable never prints.
    #[test]
    fn a_missing_device_is_not_mistaken_for_a_permission_failure() {
        for msg in [
            "No such device exists",
            "Failed to open device 'eth42'",
            "SIOCETHTOOL(ETHTOOL_GET_TS_INFO) ioctl failed: No such device",
        ] {
            assert!(
                !is_permission_error(msg),
                "a missing device was classified as a permission failure, which \
                 suppresses the device list: {msg:?}"
            );
        }
    }

    /// Build a `libc::timeval` from `sec`/`usec` (casting to the target's
    /// field widths).
    fn tv(sec: i64, usec: i64) -> libc::timeval {
        libc::timeval {
            tv_sec: sec as _,
            tv_usec: usec as _,
        }
    }

    // ── Read timeout vs immediate mode (CT7) ─────────────────────────────
    // The device open cannot be exercised here (no root, no NIC), so what is
    // pinned is the configuration decision: which timeout each ring format
    // gets, and that the batched one stays small enough that TPACKET_V3's
    // block-retire timer is not a latency regression.

    /// Immediate mode keeps the long-standing 100 ms read bound. On
    /// TPACKET_V2 this is only how long libpcap waits inside one read, and
    /// immediate delivery means it rarely waits at all.
    #[test]
    fn immediate_mode_keeps_the_hundred_millisecond_read_timeout() {
        assert_eq!(read_timeout_ms(true), 100);
    }

    /// Turning immediate mode off selects TPACKET_V3, where libpcap passes the
    /// read timeout to the kernel as `tp_retire_blk_tov`. Reusing 100 ms there
    /// would delay every packet on a link too quiet to fill a block by up to
    /// 100 ms — the regression this shorter value exists to prevent.
    #[test]
    fn batched_mode_uses_a_short_block_retire_timeout() {
        let batched = read_timeout_ms(false);
        assert!(
            batched < read_timeout_ms(true),
            "the V3 block-retire timer must be shorter than the V2 read bound"
        );
        assert!(
            (1..=10).contains(&batched),
            "a block-retire timer of {batched} ms is either a latency \
             regression (too long) or pointless churn (0 = retire only when \
             full)"
        );
    }

    /// The batched retire timer must stay well inside the interval the idle
    /// loop already blocks for, so choosing TPACKET_V3 can never be the thing
    /// that makes a capture feel slow.
    #[cfg(unix)]
    #[test]
    fn batched_timeout_is_far_below_the_idle_poll_interval() -> Result<(), TestError> {
        let batched = u128::try_from(read_timeout_ms(false))
            .map_err(|e| format!("non-negative timeout: {e:?}"))?;
        assert!(
            batched * 10 <= POLL_INTERVAL.as_millis(),
            "block-retire timer {batched} ms is not an order of magnitude \
             below the {} ms idle poll",
            POLL_INTERVAL.as_millis()
        );
        Ok(())
    }

    /// A non-positive timeout is never produced. Zero would mean "retire a V3
    /// block only when it is full", which on a quiet link holds packets
    /// indefinitely; negative is not a timeout at all.
    #[test]
    fn read_timeout_is_always_positive() {
        for immediate in [true, false] {
            assert!(
                read_timeout_ms(immediate) > 0,
                "immediate={immediate} produced a non-positive read timeout"
            );
        }
    }

    // ── poll_timeout_millis: overflow-safe Duration → c_int conversion ────
    /// Tests that the Duration → `poll(2)` millisecond conversion clamps
    /// instead of wrapping negative.
    #[cfg(unix)]
    mod poll_timeout {
        use super::*;
        use std::time::Duration;

        /// A zero duration converts to a zero timeout.
        #[test]
        fn zero_duration_is_zero() {
            assert_eq!(poll_timeout_millis(Duration::ZERO), 0);
        }

        /// An in-range duration converts to its exact millisecond count.
        #[test]
        fn normal_duration_converts_exactly() {
            assert_eq!(poll_timeout_millis(Duration::from_millis(100)), 100);
        }

        /// Exactly `c_int::MAX` milliseconds passes through unclamped.
        #[test]
        fn boundary_at_int_max_is_preserved() {
            let max = libc::c_int::MAX;
            assert_eq!(poll_timeout_millis(Duration::from_millis(max as u64)), max);
        }

        /// A huge duration clamps to `c_int::MAX`, never wrapping negative
        /// ("block forever" in poll(2)).
        #[test]
        fn overflowing_duration_clamps_not_wraps() {
            // A huge duration must clamp to c_int::MAX, never wrap to a small or
            // negative value (negative = "block forever" in poll(2) — the bug).
            let huge = Duration::from_millis(u64::MAX);
            assert_eq!(poll_timeout_millis(huge), libc::c_int::MAX);
            assert!(poll_timeout_millis(huge) > 0);
        }

        /// One millisecond past `c_int::MAX` clamps to `c_int::MAX`.
        #[test]
        fn one_past_int_max_clamps() {
            let over = Duration::from_millis(libc::c_int::MAX as u64 + 1);
            assert_eq!(poll_timeout_millis(over), libc::c_int::MAX);
        }
    }

    // ── wait_readable: a BOUNDED wait that returns even with no data ──────
    // This is the property the idle capture loop lacked, which let --duration
    // hang. Tested deterministically with a pipe — no capture privileges.
    /// Deterministic `wait_readable` tests using a pipe — no capture
    /// privileges required.
    #[cfg(unix)]
    mod wait_readable_tests {
        use super::*;
        use std::os::unix::io::RawFd;
        use std::time::{Duration, Instant};

        /// Create a pipe via `pipe(2)` and return `(read_fd, write_fd)`.
        fn make_pipe() -> (RawFd, RawFd) {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` is a valid 2-element array; `pipe` writes both.
            let r = unsafe { libc::pipe(fds.as_mut_ptr()) };
            assert_eq!(r, 0, "pipe(2) failed: {}", std::io::Error::last_os_error());
            (fds[0], fds[1])
        }

        /// Close a pipe fd from `make_pipe` (exactly once).
        fn close(fd: RawFd) {
            // SAFETY: `fd` came from `make_pipe` and is closed exactly once.
            unsafe { libc::close(fd) };
        }

        /// An idle fd yields `TimedOut` — the bounded-wait property the old
        /// loop lacked.
        ///
        /// The defect is a wait that never returns, so the wait runs on its
        /// own thread and this thread waits for its answer up to a ceiling
        /// far past the 80 ms asked (it once asserted "under 3 s", which a
        /// stalled host can break). At the ceiling the write end is closed,
        /// which ends any wait, and the test fails on the answer: a wait that
        /// ignored its timeout then reports `Readable` (the hang-up), not
        /// `TimedOut`. The time is held only from below.
        #[test]
        fn times_out_on_idle_fd() -> Result<(), TestError> {
            const CEILING: Duration = Duration::from_secs(30);
            let (r, w) = make_pipe();
            let start = Instant::now();
            let (tx, rx) = std::sync::mpsc::channel();
            let waiter = std::thread::spawn(move || {
                let res = wait_readable(r, Duration::from_millis(80));
                let elapsed = start.elapsed();
                let _ = tx.send(());
                (res, elapsed)
            });
            let answered = rx.recv_timeout(CEILING).is_ok();
            close(w);
            let (res, elapsed) = waiter.join().map_err(|_| "the waiter panicked")?;
            close(r);
            let res = res.map_err(|e| format!("poll ok: {e:?}"))?;
            assert!(answered, "the wait did not return within {CEILING:?}");
            assert_eq!(res, WaitResult::TimedOut, "an idle fd times out");
            assert!(
                elapsed >= Duration::from_millis(40),
                "returned too early: {elapsed:?}"
            );
            Ok(())
        }

        /// With data already queued, the wait returns `Readable` promptly.
        #[test]
        fn returns_readable_when_data_present() -> Result<(), TestError> {
            let (r, w) = make_pipe();
            // SAFETY: `w` is a live pipe fd and the buffer is 1 valid byte.
            let n = unsafe { libc::write(w, b"x".as_ptr() as *const libc::c_void, 1) };
            assert_eq!(n, 1, "write failed");
            let start = Instant::now();
            // The wait is ten minutes and the bound one: a wait that ignored
            // the queued byte would run ten times past the bound, and a host
            // loaded enough to stall this thread for a second or two (seen:
            // 1.5 s at load 36) stays far inside it.
            let res = wait_readable(r, Duration::from_secs(600))
                .map_err(|e| format!("poll ok: {e:?}"))?;
            assert_eq!(res, WaitResult::Readable);
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "should return when readable, not at its timeout: {:?}",
                start.elapsed()
            );
            close(r);
            close(w);
            Ok(())
        }

        /// A zero timeout on an idle fd returns `TimedOut` immediately.
        #[test]
        fn zero_timeout_returns_immediately() -> Result<(), TestError> {
            let (r, w) = make_pipe();
            let start = Instant::now();
            let res = wait_readable(r, Duration::ZERO).map_err(|e| format!("poll ok: {e:?}"))?;
            assert_eq!(res, WaitResult::TimedOut);
            // A zero timeout read as "no timeout" never returns on this idle
            // pipe, so the bound only has to tell a return from a hang: it
            // is far above any stall a loaded host adds.
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "a zero timeout must not wait: {:?}",
                start.elapsed()
            );
            close(r);
            close(w);
            Ok(())
        }

        /// A closed fd (POLLNVAL) surfaces as an error, never a spurious
        /// `Readable` that would hot-spin the capture loop.
        #[test]
        fn invalid_fd_is_an_error_not_a_spin() {
            // Adversarial: a closed fd yields POLLNVAL. wait_readable must
            // surface an error (fatal) rather than report Readable, which —
            // paired with a no-op next_packet — would hot-spin forever.
            //
            // The fd table is process-global, so a bare close(r) + poll(r)
            // races other parallel tests that can recycle the freed number
            // into a live pipe (making the poll succeed). Retry with fresh
            // pipes until one poll lands on a genuinely-closed fd: a correct
            // wait_readable errors on the first non-recycled attempt, while
            // a broken one that always reports Readable exhausts every try
            // and fails. A false pass would need hundreds of consecutive
            // recycle wins — astronomically unlikely.
            let mut saw_error = false;
            for _ in 0..512 {
                let (r, w) = make_pipe();
                close(r);
                let res = wait_readable(r, Duration::from_millis(5));
                close(w);
                if res.is_err() {
                    saw_error = true;
                    break;
                }
            }
            assert!(
                saw_error,
                "a closed fd must error (POLLNVAL); wait_readable never did"
            );
        }
    }

    /// An in-range timeval converts to the exact seconds + microseconds.
    #[test]
    fn valid_timestamp_converts_exactly() {
        let dt = pcap_ts_to_chrono(tv(1_700_000_000, 123_456));
        assert_eq!(dt.timestamp(), 1_700_000_000);
        assert_eq!(dt.timestamp_subsec_micros(), 123_456);
    }

    /// `tv_usec = 999_999` is the last valid value and converts exactly.
    #[test]
    fn usec_boundary_999_999_is_valid() {
        let dt = pcap_ts_to_chrono(tv(0, 999_999));
        assert_eq!(dt.timestamp(), 0);
        assert_eq!(dt.timestamp_subsec_micros(), 999_999);
    }

    /// `tv_sec = 0` is a real epoch timestamp, not an error fallback.
    #[test]
    fn zero_timestamp_is_valid_epoch() {
        // A pcap with tv_sec = 0 is a real (if odd) timestamp, not an error:
        // it must convert to the epoch, not fall back to "now".
        let dt = pcap_ts_to_chrono(tv(0, 0));
        assert_eq!(dt.timestamp(), 0);
        assert_eq!(dt.timestamp_subsec_micros(), 0);
    }

    /// A negative `tv_usec` falls back to "now" without panicking and bumps
    /// the invalid-timestamp counter.
    #[test]
    #[serial_test::serial(invalid_timestamps)]
    fn negative_usec_does_not_panic_and_is_counted() {
        // Corrupted tv_usec: `as u32` wraps -1 to u32::MAX, and the old
        // `* 1000` overflowed (panic in debug builds). Must instead fall
        // back cleanly and count the event.
        let before = INVALID_PCAP_TIMESTAMPS.load(Ordering::Relaxed);
        let dt = pcap_ts_to_chrono(tv(1_700_000_000, -1));
        let after = INVALID_PCAP_TIMESTAMPS.load(Ordering::Relaxed);
        assert!(after > before, "invalid timestamp must be counted");
        // Fallback stamps with "now" (within a generous window).
        assert!((Utc::now() - dt).num_seconds().abs() < 60);
    }

    /// `tv_usec >= 1_000_000` is corrupt: falls back to "now" and counts.
    #[test]
    #[serial_test::serial(invalid_timestamps)]
    fn oversized_usec_falls_back_and_is_counted() {
        // tv_usec must be < 1_000_000; 5_000_000 is corrupt.
        let before = INVALID_PCAP_TIMESTAMPS.load(Ordering::Relaxed);
        let dt = pcap_ts_to_chrono(tv(1_700_000_000, 5_000_000));
        let after = INVALID_PCAP_TIMESTAMPS.load(Ordering::Relaxed);
        assert!(after > before, "invalid timestamp must be counted");
        assert!((Utc::now() - dt).num_seconds().abs() < 60);
    }

    /// An unrepresentable `tv_sec` (i64::MAX) falls back to "now" and
    /// counts.
    #[test]
    #[serial_test::serial(invalid_timestamps)]
    fn out_of_range_sec_falls_back_and_is_counted() {
        let before = INVALID_PCAP_TIMESTAMPS.load(Ordering::Relaxed);
        let dt = pcap_ts_to_chrono(tv(i64::MAX, 0));
        let after = INVALID_PCAP_TIMESTAMPS.load(Ordering::Relaxed);
        assert!(after > before, "invalid timestamp must be counted");
        assert!((Utc::now() - dt).num_seconds().abs() < 60);
    }

    // ── Buffer size conversion (MiB, page-aligned, overflow-safe) ────────

    /// The multiplier is MiB, not decimal MB. Every surface — the field name,
    /// the `-B` help text, `docs/cli-reference.md` — says MiB, and the old
    /// `mb * 1_000_000` quietly delivered 61.04 MiB for `--buffer 64`.
    #[test]
    fn buffer_size_uses_mebibytes_not_megabytes() {
        assert_eq!(buffer_size_bytes(64), 64 * 1024 * 1024);
        assert_eq!(buffer_size_bytes(1), 1_048_576);
        assert_ne!(
            buffer_size_bytes(64),
            64_000_000,
            "decimal MB is the bug this test exists to prevent"
        );
    }

    /// Every accepted size is a whole multiple of 4 KiB, 16 KiB and 64 KiB
    /// pages. 64 KiB matters specifically: aarch64 server kernels are commonly
    /// built with 64 KiB pages, and 64,000,000 is not a multiple of 65,536.
    #[test]
    fn buffer_size_is_page_aligned_for_every_common_page_size() {
        for mb in [1u32, 2, 8, 64, 256, MAX_BUFFER_MB] {
            let bytes = buffer_size_bytes(mb) as u32;
            for page in [4096u32, 16384, 65536] {
                assert_eq!(
                    bytes % page,
                    0,
                    "{mb} MiB = {bytes} B is not a multiple of a {page} B page"
                );
            }
        }
    }

    /// A size past the `int` ceiling must clamp, never wrap. `--buffer 2148`
    /// used to hand libpcap -2_146_967_296, and `--buffer 5000` overflowed
    /// `u32` before the cast even happened.
    #[test]
    fn buffer_size_clamps_instead_of_wrapping_negative() {
        for mb in [2048u32, 2148, 4000, 5000, 100_000, u32::MAX] {
            let bytes = buffer_size_bytes(mb);
            assert!(
                bytes > 0,
                "--buffer {mb} produced {bytes}; a non-positive buffer size is \
                 the overflow bug"
            );
            assert!(
                bytes <= MAX_BUFFER_MB as i32 * 1024 * 1024,
                "--buffer {mb} produced {bytes}, above the clamp"
            );
        }
        assert_eq!(
            buffer_size_bytes(u32::MAX),
            MAX_BUFFER_MB as i32 * 1024 * 1024
        );
    }

    // ── Capture-buffer fallback ladder (CT2) ─────────────────────────────

    /// The ladder starts at what was asked for. Anything else silently
    /// capturing with a different ring than the operator requested is the
    /// defect this whole path exists to avoid.
    #[test]
    fn buffer_ladder_tries_the_requested_size_first() {
        assert_eq!(buffer_ladder(64)[0], 64);
        assert_eq!(buffer_ladder(256)[0], 256);
    }

    /// Each step halves and the ladder bottoms out at the 2 MiB floor, so a
    /// host that cannot give us 64 MiB still captures rather than failing.
    #[test]
    fn buffer_ladder_halves_down_to_the_floor() {
        assert_eq!(buffer_ladder(64), vec![64, 32, 16, 8, 4, 2]);
    }

    /// An explicit small request is honored exactly — never promoted upward,
    /// and never given extra fallback steps it did not ask for. An operator
    /// who passes `-B 1` on a tiny box means it.
    #[test]
    fn buffer_ladder_never_promotes_an_explicit_small_request() {
        assert_eq!(buffer_ladder(1), vec![1]);
        assert_eq!(buffer_ladder(2), vec![2]);
    }

    /// The ladder always terminates and never yields a zero-size ring — a
    /// `buffer_size(0)` would be a nonsense argument to libpcap.
    #[test]
    fn buffer_ladder_always_terminates_above_zero() {
        for mb in [0u32, 1, 3, 5, 7, 100, 1024, u32::MAX] {
            let ladder = buffer_ladder(mb);
            assert!(!ladder.is_empty(), "ladder for {mb} must not be empty");
            assert!(
                ladder.len() < 64,
                "ladder for {mb} must terminate, got {} entries",
                ladder.len()
            );
            assert!(
                ladder.iter().all(|&m| m > 0),
                "ladder for {mb} yielded a zero-size buffer: {ladder:?}"
            );
        }
    }

    // ── Kernel drop accounting (CT1) ─────────────────────────────────────

    /// Build a `pcap::Stat`. The struct's fields are public but its
    /// constructor is not, so tests transmute-free by going through the
    /// public field syntax the crate exposes.
    fn stat(received: u32, dropped: u32, if_dropped: u32) -> pcap::Stat {
        pcap::Stat {
            received,
            dropped,
            if_dropped,
        }
    }

    /// libpcap reports CUMULATIVE per-handle totals, so folding must add the
    /// DELTA. Two successive readings of 10 then 25 are 25 drops in total, not
    /// 35 — getting this wrong double-counts every poll for the life of the
    /// run, which would turn a healthy capture into a permanent red warning.
    #[test]
    #[serial_test::serial(kernel_drop_counts)]
    fn fold_stats_accumulates_deltas_not_absolute_totals() {
        let before = KERNEL_DROPPED.load(Ordering::Relaxed);
        let (mut prev_d, mut prev_i) = (0u32, 0u32);

        fold_stats("test0", &stat(100, 10, 0), 64, &mut prev_d, &mut prev_i);
        fold_stats("test0", &stat(200, 25, 0), 64, &mut prev_d, &mut prev_i);

        let observed = KERNEL_DROPPED.load(Ordering::Relaxed) - before;
        assert_eq!(
            observed, 25,
            "two cumulative readings of 10 then 25 are 25 drops, not 35"
        );
        assert_eq!(prev_d, 25, "previous reading must advance to the latest");
    }

    /// A reading that goes BACKWARDS (counter wrap, or a driver that resets
    /// its own stats) must not underflow into a ~4-billion-drop delta.
    #[test]
    #[serial_test::serial(kernel_drop_counts)]
    fn fold_stats_saturates_on_a_backwards_counter() {
        let before = KERNEL_DROPPED.load(Ordering::Relaxed);
        let (mut prev_d, mut prev_i) = (500u32, 0u32);

        fold_stats("test1", &stat(10, 3, 0), 64, &mut prev_d, &mut prev_i);

        let observed = KERNEL_DROPPED.load(Ordering::Relaxed) - before;
        assert_eq!(
            observed, 0,
            "a backwards counter must contribute 0, not underflow"
        );
        assert_eq!(prev_d, 3, "previous reading still resyncs to the new value");
    }

    /// Interface drops are tracked separately from ring-buffer drops, because
    /// the remedy differs: `-B/--buffer` fixes the first and cannot fix the
    /// second.
    #[test]
    #[serial_test::serial(kernel_drop_counts)]
    fn fold_stats_separates_interface_drops_from_buffer_drops() {
        let before_kernel = KERNEL_DROPPED.load(Ordering::Relaxed);
        let before_iface = IFACE_DROPPED.load(Ordering::Relaxed);
        let (mut prev_d, mut prev_i) = (0u32, 0u32);

        fold_stats("test2", &stat(1000, 0, 7), 64, &mut prev_d, &mut prev_i);

        assert_eq!(
            KERNEL_DROPPED.load(Ordering::Relaxed) - before_kernel,
            0,
            "an interface drop is not a kernel-buffer drop"
        );
        assert_eq!(
            IFACE_DROPPED.load(Ordering::Relaxed) - before_iface,
            7,
            "interface drops must be counted in their own total"
        );
    }

    /// A clean poll (nothing dropped) must not touch the totals at all — a
    /// healthy capture polls this once a second for its whole life.
    #[test]
    #[serial_test::serial(kernel_drop_counts)]
    fn fold_stats_is_a_no_op_when_nothing_dropped() {
        let before = kernel_drop_counts();
        let (mut prev_d, mut prev_i) = (4u32, 9u32);

        fold_stats("test3", &stat(5000, 4, 9), 64, &mut prev_d, &mut prev_i);

        assert_eq!(
            kernel_drop_counts(),
            before,
            "an unchanged reading must not move either counter"
        );
    }

    /// The drop warning must quote the buffer THIS run got, not a constant.
    ///
    /// It used to read "(default 2 MiB)", hardcoded, and stayed that way when
    /// `DEFAULT_BUFFER_MB` became 64. An operator dropping packets at the
    /// default was told they were on 2 MiB — so the obvious remedy, "raise the
    /// buffer", looked untried when they were already 32x above the figure in
    /// front of them. The number in the message is the one they act on, so it
    /// has to come from the run.
    #[test]
    fn the_drop_warning_quotes_the_buffer_this_run_actually_got() {
        let msg = drop_warning("eth0", &stat(1000, 12, 3), 64);
        assert!(
            msg.contains("kernel capture buffer is 64 MiB"),
            "the operator needs the size in use, got: {msg}"
        );

        // A ladder step-down is exactly when the requested size and the real
        // one differ, and exactly when quoting the wrong one misleads most.
        let stepped = drop_warning("eth0", &stat(1000, 12, 3), 8);
        assert!(
            stepped.contains("kernel capture buffer is 8 MiB"),
            "after a ladder step-down the granted size is what matters: {stepped}"
        );

        assert!(
            !msg.contains("default 2 MiB"),
            "no hardcoded default: that is the claim that went stale, {msg}"
        );
        assert!(
            msg.contains("(kernel buffer: 12, interface/driver: 3)"),
            "both drop counts stay separate in the text: {msg}"
        );
    }

    /// Above the ceiling, the reported size must be the one libpcap got.
    ///
    /// `buffer_ladder` deliberately does not clamp — it starts at what was
    /// asked for — so the requested and effective sizes diverge past
    /// `MAX_BUFFER_MB`. Reporting the request would tell someone who passed
    /// `--buffer 5000` that they have a 5000 MiB ring while `buffer_size_bytes`
    /// handed the kernel 2047 MiB, and they would go looking for the drops
    /// anywhere but the buffer.
    #[test]
    fn an_over_ceiling_request_reports_the_clamped_size_not_the_request() {
        assert_eq!(
            effective_buffer_mb(5000),
            MAX_BUFFER_MB,
            "past the C-int ceiling the effective size is the clamp"
        );
        assert_eq!(
            effective_buffer_mb(64),
            64,
            "an ordinary size passes through untouched"
        );
        // The reported figure and the bytes libpcap receives must agree.
        assert_eq!(
            buffer_size_bytes(5000),
            (MAX_BUFFER_MB as i32) * 1024 * 1024,
            "the clamp the message quotes is the clamp the bytes went through"
        );

        let msg = drop_warning("eth0", &stat(1, 1, 0), effective_buffer_mb(5000));
        assert!(
            msg.contains(&format!("kernel capture buffer is {MAX_BUFFER_MB} MiB")),
            "the operator must see the ring they have, not the one they asked \
             for: {msg}"
        );
    }

    /// Whatever the default becomes, the warning must never state a different
    /// one. This is the assertion the old text would have failed the moment
    /// `DEFAULT_BUFFER_MB` moved off 2.
    #[test]
    fn the_drop_warning_never_states_a_default_that_can_drift() {
        let msg = drop_warning("eth0", &stat(1, 1, 0), crate::capture::DEFAULT_BUFFER_MB);
        assert!(
            msg.contains(&format!(
                "kernel capture buffer is {} MiB",
                crate::capture::DEFAULT_BUFFER_MB
            )),
            "a default-buffer run must report the default it truly has: {msg}"
        );
        assert!(
            !msg.to_lowercase().contains("default"),
            "the message must quote the live value, never name a default: {msg}"
        );
    }

    // ── What one poll(2) result means ─────────────────────────────────────
    //
    // `wait_readable` can only be driven to the answers a pipe can produce:
    // readable, timed out, and POLLNVAL. EINTR needs a signal to land inside
    // the call and a hard failure needs the kernel to refuse `poll` itself, so
    // the decision is pinned with the kernel's answer as an argument.

    /// A signal interrupting the wait is a timeout, so the loop re-checks the
    /// shutdown flag at once -- never a fatal capture error.
    #[cfg(unix)]
    #[test]
    fn an_interrupted_poll_is_a_timeout_not_a_failure() -> Result<(), TestError> {
        let eintr = Err(std::io::Error::from_raw_os_error(libc::EINTR));
        assert_eq!(
            poll_outcome(eintr, 0).map_err(|e| format!("not fatal: {e:?}"))?,
            WaitResult::TimedOut
        );
        Ok(())
    }

    /// Any other failure of `poll` itself is returned as the kernel's error.
    #[cfg(unix)]
    #[test]
    fn a_failing_poll_is_returned_as_the_kernels_error() -> Result<(), TestError> {
        let err = poll_outcome(Err(std::io::Error::from_raw_os_error(libc::ENOMEM)), 0)
            .err()
            .ok_or("fatal")?;
        assert_eq!(err.raw_os_error(), Some(libc::ENOMEM));
        Ok(())
    }

    /// Nothing ready is a timeout, whatever `revents` happens to hold.
    #[cfg(unix)]
    #[test]
    fn nothing_ready_is_a_timeout() -> Result<(), TestError> {
        assert_eq!(
            poll_outcome(Ok(0), libc::POLLNVAL).map_err(|e| format!("ok: {e:?}"))?,
            WaitResult::TimedOut
        );
        Ok(())
    }

    /// A ready descriptor is readable -- including on POLLERR or POLLHUP,
    /// which `next_packet` surfaces as the real error -- except POLLNVAL,
    /// which means the descriptor is not open and would spin the loop.
    #[cfg(unix)]
    #[test]
    fn a_ready_descriptor_is_readable_unless_it_is_invalid() -> Result<(), TestError> {
        for revents in [libc::POLLIN, libc::POLLERR, libc::POLLHUP] {
            assert_eq!(
                poll_outcome(Ok(1), revents).map_err(|e| format!("ok: {e:?}"))?,
                WaitResult::Readable,
                "revents {revents:#x}"
            );
        }
        let err = poll_outcome(Ok(1), libc::POLLNVAL)
            .err()
            .ok_or("an invalid fd is fatal")?;
        assert!(err.to_string().contains("POLLNVAL"), "{err}");
        Ok(())
    }

    // ── Opening fails before anything is captured ───────────────────────
    //
    // A live open needs CAP_NET_RAW and a real interface, so the capture loop
    // itself is out of reach here. Asking for a device that does not exist
    // fails at the open for every caller, privileged or not, which is enough
    // to drive what happens around the open.

    /// A `--cores N` capture whose fanout probe fails falls back to one
    /// socket, says so, and still reports the device failure on the
    /// readiness channel rather than hanging the launch.
    #[test]
    fn a_fanout_whose_probe_fails_falls_back_to_one_socket_and_still_reports()
    -> Result<(), TestError> {
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        let config = crate::capture::CaptureConfig::default();
        let mut result = None;
        let logs = capture_logs(|| {
            result = Some(capture_live_fanout(
                "sipnab-no-such-dev0",
                &config,
                tx,
                Some(ready_tx),
                4,
                None,
            ));
        });

        assert!(
            result.ok_or("ran")?.is_err(),
            "a nonexistent device cannot be captured"
        );
        let reported = ready_rx
            .try_recv()
            .map_err(|e| format!("the fallback answers readiness: {e:?}"))?
            .err()
            .ok_or("with the failure")?;
        assert!(reported.contains("sipnab-no-such-dev0"), "{reported}");
        assert!(
            logs.contains("'sipnab-no-such-dev0'") && logs.contains("one socket"),
            "the fallback is announced, naming the device: {logs}"
        );
        if cfg!(target_os = "linux") {
            assert!(
                logs.contains("could not open the device to probe PACKET_FANOUT"),
                "on Linux the fallback came from the probe, and says the probe \
                 never reached the kernel: {logs}"
            );
            assert!(
                !logs.contains("kernel refused"),
                "a device that would not open is not the kernel refusing fanout: {logs}"
            );
        }
        assert!(
            !logs.contains("capturing on 4 sockets"),
            "no group was formed: {logs}"
        );
        Ok(())
    }

    /// A buffer above the C-int ceiling is announced as clamped before the
    /// open is attempted -- the operator asked for a ring they cannot have.
    #[test]
    fn a_buffer_above_the_ceiling_is_announced_as_clamped() {
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        let config = crate::capture::CaptureConfig {
            buffer_mb: 5000,
            ..Default::default()
        };
        let logs = capture_logs(|| {
            let _ = capture_live("sipnab-no-such-dev0", &config, tx, None, None);
        });
        assert!(
            logs.contains("-B/--buffer 5000 MiB exceeds the 2047 MiB ceiling"),
            "{logs}"
        );
        assert!(logs.contains("capturing with 2047 MiB instead"), "{logs}");
    }

    /// At the ceiling exactly, nothing is clamped and nothing is said.
    #[test]
    fn a_buffer_at_the_ceiling_is_not_announced() {
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        let config = crate::capture::CaptureConfig {
            buffer_mb: MAX_BUFFER_MB,
            ..Default::default()
        };
        let logs = capture_logs(|| {
            let _ = capture_live("sipnab-no-such-dev0", &config, tx, None, None);
        });
        assert!(!logs.contains("ceiling"), "{logs}");
    }

    /// The first failure in join order is the one returned, a panic counts as
    /// a failure, and a group whose threads all finished cleanly is `Ok`.
    #[test]
    fn a_fanout_returns_the_first_thread_failure_in_join_order() -> Result<(), TestError> {
        let spawn = |r: Result<()>| std::thread::spawn(move || r);
        let handles = vec![
            spawn(Ok(())),
            spawn(Err(anyhow::anyhow!("second socket failed"))),
            spawn(Err(anyhow::anyhow!("third socket failed"))),
        ];
        let err = first_thread_error(handles).err().ok_or("a socket failed")?;
        assert_eq!(err.to_string(), "second socket failed");

        // The panic is the fixture: a socket thread that dies instead of
        // returning, which `first_thread_error` must report as a failure.
        let panicked = vec![
            spawn(Ok(())),
            std::thread::spawn(|| -> Result<()> { panic!("socket thread panicked") }),
        ];
        let err = first_thread_error(panicked)
            .err()
            .ok_or("a panic is a failure")?;
        assert_eq!(err.to_string(), "a capture thread panicked");

        assert!(first_thread_error(vec![spawn(Ok(())), spawn(Ok(()))]).is_ok());
        Ok(())
    }

    /// Only the first socket of a group answers the readiness handshake, so
    /// the caller receives one answer however many sockets the group has.
    #[test]
    fn a_fanout_answers_readiness_from_its_first_socket_only() -> Result<(), TestError> {
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(4);
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        let config = crate::capture::CaptureConfig::default();
        let handles = spawn_fanout_sockets(
            FanoutSocket {
                device: "sipnab-no-such-dev0",
                config: &config,
                tx: &tx,
                ready_tx: Some(&ready_tx),
                reconfigure: None,
                group: 7,
            },
            3,
        )
        .map_err(|e| format!("threads start: {e:?}"))?;
        let err = first_thread_error(handles)
            .err()
            .ok_or("the device does not exist")?;
        assert!(err.to_string().contains("sipnab-no-such-dev0"), "{err}");
        let answers: Vec<Result<(), String>> = ready_rx.try_iter().collect();
        assert_eq!(answers.len(), 1, "one answer, from socket 0: {answers:?}");
        assert!(answers[0].is_err(), "{answers:?}");
        Ok(())
    }

    /// A read loop session over `config`, sending on `tx`, numbering its own
    /// frames under the source name `eth0`.
    fn session<'a>(config: &'a CaptureConfig, tx: PacketTx) -> LiveSession<'a> {
        LiveSession {
            device: "eth0",
            config,
            tx,
            reconfigure: None,
            link_type: 1,
            interface_name: Some(crate::capture::packet::SourceName::interned("eth0")),
            start: std::time::Instant::now(),
            count: 0,
            frames: frame_counter_for(None),
            drops: DropTracker {
                last_stats: std::time::Instant::now(),
                prev_dropped: 0,
                prev_if_dropped: 0,
                granted_mb: 64,
            },
            seen: 0,
            receiver_gone: false,
            unread: Unread::Exactly(0),
            installed_filter_gen: 0,
            #[cfg(unix)]
            poll_fd: -1,
        }
    }

    /// A delivered frame carries its source, its link type and its ordinal,
    /// and is counted once it is on the channel.
    #[test]
    fn a_delivered_frame_is_stamped_numbered_and_counted() -> Result<(), TestError> {
        let config = CaptureConfig::default();
        let (tx, rx) = crate::capture::channel::packet_channel(16);
        let mut live = session(&config, tx);
        let header = pcap::PacketHeader {
            ts: tv(1_700_000_000, 5),
            caplen: 3,
            len: 9,
        };
        let data = [1u8, 2, 3];
        for _ in 0..2 {
            assert_eq!(
                live.deliver(&pcap::Packet::new(&header, &data)),
                ReadStep::Continue
            );
        }
        assert_eq!(live.count, 2);
        let timeout = std::time::Duration::from_secs(1);
        for ordinal in 0..2 {
            let p = rx
                .recv_timeout(timeout)
                .map_err(|e| format!("delivered: {e:?}"))?;
            assert_eq!(p.interface.as_deref(), Some("eth0"));
            assert_eq!(p.link_type, 1);
            assert_eq!((p.caplen, p.origlen), (3, 9));
            assert_eq!(&p.data[..], &data);
            assert_eq!(p.origin.map(|o| o.ordinal), Some(ordinal));
        }
        Ok(())
    }

    /// Delivering a frame allocates exactly once: the copy of the frame out of
    /// the capture ring, which the ring reuses as soon as the read returns.
    ///
    /// The source name is the same for every frame of a socket, so stamping
    /// it must not allocate. It used to cost two allocations per frame (a
    /// `String` clone, then an `Arc<str>` built from it), at the rate the
    /// capture runs at (PERF-1).
    #[test]
    fn delivering_a_frame_allocates_only_its_copy() -> Result<(), TestError> {
        let config = CaptureConfig::default();
        let (tx, rx) = crate::capture::channel::packet_channel(16);
        let mut live = session(&config, tx);
        let header = pcap::PacketHeader {
            ts: tv(1_700_000_000, 5),
            caplen: 3,
            len: 9,
        };
        let data = [1u8, 2, 3];
        // The first send may set up the channel's own state; measure a later
        // one.
        assert_eq!(
            live.deliver(&pcap::Packet::new(&header, &data)),
            ReadStep::Continue,
            "the receiver is alive"
        );
        let (allocations, step) = crate::test_alloc::allocations_during(|| {
            live.deliver(&pcap::Packet::new(&header, &data))
        });
        assert_eq!(step, ReadStep::Continue, "the receiver is alive");
        assert_eq!(allocations, 1, "one allocation per frame: its copy");
        let timeout = std::time::Duration::from_secs(1);
        for _ in 0..2 {
            let p = rx
                .recv_timeout(timeout)
                .map_err(|e| format!("delivered: {e:?}"))?;
            assert_eq!(
                p.interface.as_deref(),
                Some("eth0"),
                "stamped with its device"
            );
        }
        Ok(())
    }

    /// A frame the receiver can no longer take stops the loop and is not
    /// counted.
    #[test]
    fn a_frame_with_no_receiver_stops_the_loop_uncounted() {
        let config = CaptureConfig::default();
        let (tx, rx) = crate::capture::channel::packet_channel(16);
        drop(rx);
        let mut live = session(&config, tx);
        let header = pcap::PacketHeader {
            ts: tv(1, 0),
            caplen: 1,
            len: 1,
        };
        assert_eq!(
            live.deliver(&pcap::Packet::new(&header, &[0u8])),
            ReadStep::Stop
        );
        assert_eq!(live.count, 0);
    }

    /// `--count N` stops the loop once N packets are sent, not one later, and
    /// no limit never stops it.
    #[test]
    fn the_count_limit_is_reached_at_exactly_the_limit() {
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        let limited = CaptureConfig {
            count: Some(2),
            ..Default::default()
        };
        let mut live = session(&limited, tx.clone());
        live.count = 1;
        assert!(!live.count_limit_reached());
        live.count = 2;
        assert!(live.count_limit_reached());

        let unlimited = CaptureConfig::default();
        let mut live = session(&unlimited, tx);
        live.count = u64::MAX;
        assert!(!live.count_limit_reached());
    }

    /// The closing line is a warning naming both counts when either drop
    /// counter is non-zero, and a plain info line when nothing was dropped.
    #[test]
    fn the_closing_line_warns_when_either_counter_dropped_anything() {
        for drops in [(3, 0), (0, 4)] {
            let logs = capture_logs(|| log_capture_summary("eth0", 10, drops, false));
            assert!(
                logs.contains("WARN")
                    && logs.contains(&format!(
                        "{} dropped by the kernel buffer and {} by the interface",
                        drops.0, drops.1
                    ))
                    && logs.contains("THIS ANALYSIS IS INCOMPLETE"),
                "{logs}"
            );
        }
        let logs = capture_logs(|| log_capture_summary("eth0", 10, (0, 0), false));
        assert!(
            logs.contains("INFO")
                && logs.contains("Live capture on 'eth0' finished: 10 packets, no drops"),
            "{logs}"
        );
    }

    /// `no drops` is not said of a capture whose packets were lost behind
    /// libpcap, and the loss is a warning of its own, said once.
    #[test]
    #[serial_test::serial(kernel_drop_counts)]
    fn a_loss_behind_libpcap_is_never_no_drops() {
        let end = |device: &str| SourceEnd {
            device: device.to_string(),
            read: 4867,
            unread: Unread::Exactly(133),
        };
        let logs = capture_logs(|| {
            log_capture_end(&[end("eth0"), end("eth1")], Some("133 left unread"));
        });
        assert!(!logs.contains("no drops"), "{logs}");
        assert!(logs.contains("'eth0' finished: 4867 packets"), "{logs}");
        assert_eq!(logs.matches("133 left unread").count(), 1, "{logs}");
        assert!(logs.contains("WARN"), "{logs}");
    }

    /// A frozen buffer is empty once every packet the kernel put in it was
    /// read, at once, or, where the two counts cannot agree, once it has
    /// stayed quiet.
    #[test]
    fn a_frozen_buffer_is_empty_when_all_was_seen_or_it_stays_quiet() {
        use EmptyRead::Timeout;
        let start = std::time::Instant::now();
        let at = |ms| start + std::time::Duration::from_millis(ms);
        let mut q = Quiet::new(true, start);
        assert!(
            !q.counts_final(at(1)),
            "a packet may still be on its way in"
        );
        assert!(q.counts_final(at(5)), "not after this long");
        assert!(q.is_empty(Timeout, at(5), Some(10), 10), "all seen");
        assert!(!q.is_empty(Timeout, at(5), Some(10), 9), "one to come");
        assert!(!q.is_empty(Timeout, at(99), None, 9), "no count to go by");
        assert!(q.is_empty(Timeout, at(100), Some(20), 10), "quiet for long");
        assert!(q.is_empty(Timeout, at(100), None, 0), "quiet, no count");
    }

    /// The loopback device counts each packet twice. Past 2^31 packets the
    /// counts are further apart than half their range, and that is still not
    /// "all seen": only equal counts are, on either side of the wrap.
    #[test]
    fn counts_that_wrapped_are_all_seen_only_when_equal() {
        let start = std::time::Instant::now();
        let mut q = Quiet::new(true, start);
        for packets in [1u64 << 31, (1 << 31) + 5, (1 << 32) - 1, (1 << 32) + 7] {
            let (seen, twice) = (packets as u32, (packets * 2) as u32);
            assert!(
                !q.is_empty(EmptyRead::Timeout, start, Some(twice), seen),
                "{packets} packets, each counted twice"
            );
            assert!(
                q.is_empty(EmptyRead::Timeout, start, Some(seen), seen),
                "{packets} packets, each counted once"
            );
            assert!(
                !q.is_empty(EmptyRead::Timeout, start, Some(seen.wrapping_add(1)), seen),
                "{packets} packets, one of them still to come"
            );
        }
    }

    /// A consumer that stalls holds a packet for longer than the settle time,
    /// and the breaker breaks the next read. Neither says the buffer is empty.
    #[test]
    fn a_stalled_consumer_and_a_broken_read_are_not_an_empty_buffer() {
        let start = std::time::Instant::now();
        let at = |ms| start + std::time::Duration::from_millis(ms);
        let mut q = Quiet::new(true, start);
        q.packet_done(at(400));
        assert!(
            !q.is_empty(EmptyRead::Timeout, at(400), None, 5),
            "the time runs from the end of the stall"
        );
        for ms in [401, 500, 600, 900] {
            assert!(
                !q.is_empty(EmptyRead::Broken, at(ms), None, 5),
                "a broken read of a socket never looked at its buffer"
            );
        }
        assert!(
            q.is_empty(EmptyRead::Timeout, at(500), None, 5),
            "an empty read did"
        );
    }

    /// A netmap read blocks, so only the breaker ends it. Two breaks in a row
    /// with no packet between them are an empty buffer; one is not.
    #[test]
    fn a_read_that_blocks_is_empty_after_two_breaks_in_a_row() {
        use EmptyRead::Broken;
        let start = std::time::Instant::now();
        let at = |ms| start + std::time::Duration::from_millis(ms);
        let mut q = Quiet::new(false, start);
        assert!(!q.is_empty(Broken, at(150), None, 5), "the first");
        q.packet_done(at(160));
        assert!(!q.is_empty(Broken, at(300), None, 6), "the first again");
        assert!(q.is_empty(Broken, at(301), None, 6), "the second");
        assert!(!q.counts_final(at(301)), "no count without a freeze");
    }

    /// The filter that freezes a socket keeps out what arrives after it and
    /// leaves what is already queued.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_frozen_socket_keeps_what_it_holds_and_takes_no_more() -> Result<(), TestError> {
        use std::os::unix::io::AsRawFd;
        let rx = std::net::UdpSocket::bind("127.0.0.1:0")?;
        rx.set_read_timeout(Some(std::time::Duration::from_millis(100)))?;
        let tx = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let to = rx.local_addr()?;
        tx.send_to(b"before", to)?;
        assert!(reject_all(rx.as_raw_fd()), "a socket takes the filter");
        tx.send_to(b"after", to)?;
        let mut buf = [0u8; 16];
        let n = rx.recv(&mut buf)?;
        assert_eq!(&buf[..n], b"before", "what it held is still there");
        assert!(rx.recv(&mut buf).is_err(), "nothing entered after it");
        assert!(!reject_all(-1), "no socket, no freeze");
        Ok(())
    }

    /// The fanout announcement states the ring the whole group asks for: the
    /// per-socket `-B` times the number of sockets.
    #[test]
    fn the_fanout_announcement_states_the_total_ring() {
        let logs = capture_logs(|| announce_fanout("eth0", 64, 4, 7));
        assert!(
            logs.contains("capturing on 4 sockets, fanout group 7")
                && logs.contains("-B 64 MiB is per socket, so ~256 MiB of ring in total"),
            "{logs}"
        );
    }

    /// A `--duration` that has run out is a stop request.
    #[test]
    fn an_exhausted_duration_is_a_stop_request() {
        let config = CaptureConfig {
            duration: Some(std::time::Duration::ZERO),
            ..Default::default()
        };
        let (tx, _rx) = crate::capture::channel::packet_channel(16);
        assert!(session(&config, tx).stop_requested());
    }

    /// The drop warning a session's tracker gives quotes the buffer the
    /// kernel granted that session, and the tracker keeps the reading it
    /// folded as the base for the next one.
    #[test]
    #[serial_test::serial(kernel_drop_counts)]
    fn the_drop_tracker_quotes_the_buffer_it_was_granted() {
        // The warning is once per process; this test owns it while the
        // serial group is held.
        DROP_REPORTED.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut drops = DropTracker {
            last_stats: std::time::Instant::now(),
            prev_dropped: 0,
            prev_if_dropped: 0,
            granted_mb: 8,
        };
        let logs = capture_logs(|| drops.fold("eth0", &stat(100, 5, 2)));
        assert!(logs.contains("kernel capture buffer is 8 MiB"), "{logs}");
        assert_eq!((drops.prev_dropped, drops.prev_if_dropped), (5, 2));
    }

    /// Run `f` under a thread-local subscriber and return what it logged.
    fn capture_logs(f: impl FnOnce()) -> String {
        crate::test_utils::capture_logs(tracing::Level::DEBUG, f)
    }
}

#[cfg(test)]
mod fanout_fallback_warning_tests {
    use super::{ProbeFailure, fanout_fallback_warning};

    /// A device that would not open never reached the kernel's fanout, so the
    /// warning must not blame the kernel. It used to: `--cores 4` on a missing
    /// interface logged "the kernel refused PACKET_FANOUT", sending an operator
    /// to kernel docs for what was a typo in the device name.
    #[test]
    fn a_probe_that_could_not_open_the_device_does_not_blame_the_kernel() {
        let failure = ProbeFailure::Open(anyhow::anyhow!("No such device exists"));
        let warning = fanout_fallback_warning("eth9", &failure);
        assert!(
            !warning.contains("kernel refused"),
            "an open failure is not a fanout refusal: {warning}"
        );
        assert!(
            warning.contains("could not open the device to probe PACKET_FANOUT"),
            "the warning says the probe never got as far as fanout: {warning}"
        );
        assert!(
            warning.contains("'eth9'") && warning.contains("No such device exists"),
            "the device and the real error are both named: {warning}"
        );
        assert!(
            warning.contains("one socket"),
            "the fallback is announced: {warning}"
        );
    }

    /// A device that opened and then refused the group IS the kernel refusing
    /// fanout, and the warning keeps saying so, with the scaling consequence.
    #[test]
    fn a_probe_the_kernel_refused_says_the_kernel_refused() {
        let failure = ProbeFailure::Join(anyhow::anyhow!("Operation not supported"));
        let warning = fanout_fallback_warning("eth0", &failure);
        assert!(
            warning.contains("the kernel refused PACKET_FANOUT (Operation not supported)"),
            "{warning}"
        );
        assert!(
            warning.contains("capturing on one socket")
                && warning.contains("will not scale past a single core"),
            "{warning}"
        );
    }
}
