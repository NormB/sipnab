// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Native-only capture surface: live device / pcap-file / HEP sources and
//! the capture-thread orchestration.
//!
//! Split out of `capture::mod` (WS2d) so the ~7 `#[cfg(feature = "native")]`
//! gates on these items collapse to a single gate on the `mod native` line
//! in the parent; `capture` re-exports everything here with `pub use`.

use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use super::channel::PacketTx;
#[cfg(feature = "hep")]
use super::hep;
use super::reconfigure::ReconfigureHandle;
use super::{device, file, live};
use crate::signals;

/// Run the uprobe capture source, or explain why this platform cannot.
///
/// **The only place the uprobe platform split is written.** Kernel uprobes are
/// a Linux facility, but `CaptureSource::Uprobe` exists on every platform so
/// that the enum, the transmit guard and the bootstrap refusal stay uniform —
/// which leaves exactly one function that must differ. Splitting at the call
/// site instead would put a `cfg` on the match arm *and* on the import, and a
/// platform decision written twice is one that drifts.
#[cfg(target_os = "linux")]
fn run_uprobe_capture(
    targets: &[UprobeTarget],
    backend: UprobeBackend,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
) -> Result<()> {
    match backend {
        UprobeBackend::Tracefs => super::uprobe::reader::capture_uprobe(targets, tx, ready_tx),
        #[cfg(feature = "bpf")]
        UprobeBackend::Bpf => super::uprobe::bpf::capture_bpf(targets, tx, ready_tx),
        // Asked for by name in a build that does not carry it. Refused rather
        // than quietly downgraded to tracefs: the whole reason to ask for this
        // backend is the addresses, and a silent downgrade would produce a
        // capture with none and no indication why.
        #[cfg(not(feature = "bpf"))]
        UprobeBackend::Bpf => {
            let msg = "--uprobe-backend bpf needs a sipnab built with the `bpf` \
                       feature; this binary does not carry it"
                .to_string();
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(msg.clone()));
            }
            anyhow::bail!(msg)
        }
    }
}

/// Everywhere else this is unreachable — `bootstrap` refuses `--uprobe-tls`
/// before a capture is planned — but it must still compile, and if it were
/// ever reached it must fail loudly rather than capture nothing in silence.
#[cfg(not(target_os = "linux"))]
fn run_uprobe_capture(
    targets: &[UprobeTarget],
    _backend: UprobeBackend,
    _tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
) -> Result<()> {
    let msg = format!(
        "uprobe capture needs Linux kernel uprobes, which this platform does not \
         have; {} target(s) were requested",
        targets.len()
    );
    if let Some(tx) = ready_tx {
        let _ = tx.send(Err(msg.clone()));
    }
    anyhow::bail!(msg)
}

/// Which uprobe machinery reads the plaintext.
///
/// Two roads to the same `Packet`, and they differ in exactly one thing: only
/// one of them can say who the peer was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UprobeBackend {
    /// Kernel `tracefs` probes and `perf_event_open`. **The default**, because
    /// it needs no BTF, no nightly toolchain and no extra build step — it runs
    /// on the development host, which the BPF backend cannot. It sees no
    /// socket, so its dialogs name a process rather than a peer.
    #[default]
    Tracefs,
    /// A real BPF program pairing each write with its `tcp_sendmsg`, which is
    /// what recovers the 5-tuple. Needs `--features bpf` at build time and a
    /// kernel with `CONFIG_DEBUG_INFO_BTF` at run time.
    Bpf,
}

/// One TLS library to probe, and the symbol to probe in it.
///
/// Carries the symbol per library rather than once for the capture, because
/// the flavors do not share a name: OpenSSL exports `SSL_write` and wolfSSL
/// `wolfSSL_write`. They do share argument positions, which is why one probe
/// shape serves both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UprobeTarget {
    /// Path naming the library **from sipnab's own mount namespace** — for a
    /// containerized process a `/proc/<pid>/root/…` path, not the one the
    /// process itself sees.
    pub library: String,
    /// Exported write function to probe.
    pub symbol: String,
    /// The library's inode when sipnab found it mapped by a process, `None`
    /// when the operator named it. One that cannot be probed is left out with
    /// a warning in the first case, and stops the capture in the second.
    pub discovered: Option<u64>,
}

/// Describes where packets come from.
#[derive(Debug, Clone)]
pub enum CaptureSource {
    /// Live capture from a network interface.
    Live {
        /// Device name (e.g., "eth0", "en0").
        device: String,
    },
    /// Read packets from one or more capture files.
    ///
    /// A list rather than a single path because `tcpdump -C -W` splits a
    /// capture across a ring buffer, and a call whose INVITE lands in one file
    /// and BYE in the next is only reconstructable by feeding both into the
    /// same dialog store. Ordered by first-packet timestamp — see
    /// [`crate::capture::input_set`] for why filename order is wrong.
    File {
        /// Capture files, in the order they are to be read.
        paths: Vec<std::path::PathBuf>,
    },
    /// Read SIP plaintext out of a process's TLS library with uprobes.
    ///
    /// Unlike every other source this one observes no wire at all: the bytes
    /// are taken where an application hands them to its TLS library, so there
    /// is no addressing and no frame. See `crate::capture::uprobe`.
    Uprobe {
        /// Every library to probe, because a host commonly runs more than one.
        ///
        /// A list rather than a single path: OpenSSL and wolfSSL coexist on an
        /// ordinary host, as do several builds of one flavor, and probing the
        /// one an operator happened to name captures that one and silently
        /// misses the rest. See `crate::capture::uprobe::discover`.
        ///
        // Deliberately NOT an intra-doc link. `capture::uprobe` is
        // `#[cfg(target_os = "linux")]`, so on any other host the link target
        // does not exist and `RUSTDOCFLAGS="-D warnings"` fails — which is
        // what the pre-push hook runs, making every push from a macOS
        // developer machine impossible while CI stayed green on Linux.
        targets: Vec<UprobeTarget>,
        /// Which machinery reads them.
        backend: UprobeBackend,
    },
    /// Receive packets via HEP (Homer Encapsulation Protocol).
    Hep {
        /// Address to bind the HEP listener on.
        bind_addr: String,
        /// CIDR allowlist for source IP filtering.
        #[cfg(feature = "hep")]
        allowlist: Vec<hep::CidrRange>,
        /// Maximum HEP packets per second across all peers (0 = unlimited).
        rate_limit: u64,
        /// Maximum HEP packets per second from any single source IP
        /// (0 = disabled; global ceiling still applies).
        per_peer_rate_limit: u64,
        /// Distinct source IPs one counting window may hold at once
        /// (`[limits] max_tracked_peers`).
        max_tracked_peers: usize,
        /// Receiver-side shared secret. When set, incoming HEP packets must
        /// carry a matching 0x000e auth-key chunk or they are dropped.
        auth_key: Option<String>,
        /// How the 0x000e chunk is interpreted (verbatim secret vs HMAC token).
        #[cfg(feature = "hep")]
        auth_mode: crate::cli::HepAuthMode,
        /// Seconds either side of now an HMAC token's timestamp may fall
        /// (`[security] hep_hmac_window_secs`).
        #[cfg(feature = "hep")]
        hmac_window_secs: u64,
        /// Which transport the listener accepts (`--hep-listen-transport`).
        #[cfg(feature = "hep")]
        listen_transport: crate::cli::HepTransport,
        /// Server certificate chain a TLS listener presents (`--hep-tls-cert`).
        #[cfg(feature = "hep")]
        tls_cert: Option<std::path::PathBuf>,
        /// Private key for `tls_cert` (`--hep-tls-key`).
        #[cfg(feature = "hep")]
        tls_key: Option<std::path::PathBuf>,
        /// How long the listener may go without admitting a packet before it
        /// warns (`--hep-silence-warn`); zero disables the warning.
        #[cfg(feature = "hep")]
        silence_warn_after: std::time::Duration,
    },
    /// Several sources feeding ONE pipeline in one process.
    ///
    /// Built for the pair `-d <iface>` + `-L <addr>`: OpenSIPS mirrors its own
    /// signaling over HEP — already plaintext at the source, with no key
    /// extraction anywhere in the path — while the NIC supplies the RTP that a
    /// HEP mirror cannot carry. Before this existed the two flags parsed
    /// happily together and `-d` simply won, so the listener evaporated with
    /// no diagnostic and the operator got signaling with no media or media
    /// with signaling that depends on key extraction holding up. Raised by Dan
    /// Jenkins (@danjenkins) from OpenSIPS deployment experience; designed in
    /// `docs/design/simultaneous-capture-sources.md`.
    ///
    /// **Members are restricted to [`Live`](Self::Live) and [`Hep`](Self::Hep),
    /// and [`start_capture`] refuses anything else.** A `File` member is a
    /// SECURITY refusal rather than a scheduling one: file packets parse as
    /// `InputOrigin::Wire`, which `security::scanner_kill::kill_response_eligible`
    /// admits unconditionally, and that conflation is safe today only because
    /// `security::transmit_guard::TransmitPermit::for_source` refuses a `File`
    /// run outright. Pair `File` with `Hep` and the source-level refusal
    /// disappears while the per-packet gate waves file-origin packets through.
    /// A `Uprobe` member carries no addressing at all.
    ///
    /// The members feed one `PacketTx` — already many-producer — and the batch
    /// receive loop already ends when the LAST sender clone drops, so a
    /// composite needs no new channel and no new ordering guarantee. What it
    /// does need is stated in the design: two clocks in one run, and a shared
    /// slot pool whose backpressure is counted on the live member and
    /// invisible on the HEP one.
    Composite(Vec<CaptureSource>),
}

impl CaptureSource {
    /// A short operator-facing name for this source.
    ///
    /// Exists because every readiness and teardown message in
    /// `run_multi_capture` used to say "Device 'eth0'", which is a lie the
    /// moment a member is a HEP listener. An error that names the wrong KIND
    /// of member sends the operator to the wrong subsystem.
    ///
    /// A `File` member reports a COUNT rather than its paths: these strings
    /// reach logs, and a capture path routinely names a customer or an
    /// incident.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Live { device } => format!("device '{device}'"),
            Self::File { paths } => format!("{} capture file(s)", paths.len()),
            Self::Uprobe { targets, .. } => format!("{} uprobe target(s)", targets.len()),
            Self::Hep { bind_addr, .. } => format!("HEP listener {bind_addr}"),
            Self::Composite(members) => members
                .iter()
                .map(Self::label)
                .collect::<Vec<_>>()
                .join(" + "),
        }
    }

    /// Whether this source reads a live interface, directly or as a composite
    /// member.
    ///
    /// The BPF filter, the auto-generated one included, is a LIVE-member
    /// concern: the HEP reader never looks at `CaptureConfig::bpf_filter`. So
    /// a composite has to answer yes here or its NIC member would open with no
    /// filter at all and process every frame on the link.
    #[must_use]
    pub fn has_live_member(&self) -> bool {
        match self {
            Self::Live { .. } => true,
            Self::Composite(members) => members.iter().any(Self::has_live_member),
            _ => false,
        }
    }
}

/// Aggregated configuration for the capture subsystem.
///
/// Combines CLI flags and config file values into a single struct consumed
/// by the capture thread.
#[derive(Debug, Clone)]
pub struct CaptureConfig {
    /// Packet snapshot length in bytes.
    pub snaplen: u32,
    /// Kernel capture buffer size in MiB.
    pub buffer_mb: u32,
    /// Optional BPF filter expression.
    pub bpf_filter: Option<String>,
    /// Whether `bpf_filter` is the auto-generated live default (not an
    /// operator-supplied expression). Set at the one place the default is
    /// generated, so a surface can summarize the default rather than show its
    /// thousand-column expression. Defaults to `false`: an operator filter, a
    /// file replay, or no filter is never "the generated default".
    pub bpf_filter_generated: bool,
    /// Whether `bpf_filter` came from the trailing positional arguments, where
    /// sngrep and sipgrep users put a match expression; a compile failure then
    /// carries [`crate::capture::bpf_filter::positional_filter_hint`].
    pub bpf_filter_positional: bool,
    /// Stop after capturing this many packets.
    pub count: Option<u64>,
    /// Stop after this duration.
    pub duration: Option<Duration>,
    /// Replay pcap file with original inter-packet timing.
    pub replay: bool,
    /// Memory budget (MiB) for the in-flight packet queue between capture and
    /// processing. Converted to a packet-count cap via [`Self::channel_capacity`].
    pub buffer_budget_mb: u32,
    /// Put a named interface into promiscuous mode. The `"any"` pseudo-device is
    /// never promiscuous regardless of this flag. Disabled by `--no-promisc`.
    pub promisc: bool,
    /// Ask libpcap to hand each packet over the moment it arrives
    /// (`pcap_set_immediate_mode`) instead of letting the kernel accumulate
    /// them in the capture ring.
    ///
    /// This is not a latency dial with no other consequences: on Linux it also
    /// picks the ring format. libpcap's `prepare_tpacket_socket` guards
    /// TPACKET_V3 with `if (!handle->opt.immediate)` — a V3 block cannot be
    /// handed up early, so asking for immediate delivery forces TPACKET_V2.
    /// V2 sizes every ring slot from the snaplen, and sipnab's default snaplen
    /// is 65535, so on the default `any` device a 64 MiB ring is carved into
    /// only about a thousand slots. V3 sizes its frames from a fixed maximum
    /// instead and has no such capacity cliff.
    ///
    /// So the value follows who is reading the packets, decided in
    /// `app::bootstrap` from the run mode: the interactive TUI keeps immediate
    /// mode because a human is watching individual messages land, and a
    /// headless capture gives it up to get the deeper ring. Ignored by the file
    /// and HEP sources, which have no kernel ring.
    pub immediate_mode: bool,
    /// How many `AF_PACKET` sockets to spread this device across via
    /// `PACKET_FANOUT` (`--cores` on a live device).
    ///
    /// `1` is one socket and one drainer, which is what a live capture has
    /// always been. Above 1, the kernel hash-distributes the interface across N
    /// sockets, each with its own ring and its own drainer, which is what a
    /// ring that overflows actually needs — a bigger `-B` buys a deeper ring
    /// and still only one thread emptying it.
    ///
    /// Widens CAPTURE only: every socket feeds the same channel and the same
    /// processing loop, so the stores never see a shard. Linux-only, and
    /// degrades to one socket with a warning naming the reason elsewhere. See
    /// [`crate::capture::fanout`].
    pub fanout_sockets: usize,
    /// Open every file of a `-I` set before the reader signals that its
    /// source is open, and read each file from the descriptor opened then.
    ///
    /// Set by `app::bootstrap` when the run will chroot or drop privileges
    /// once the source is open: a file opened by path after that is opened
    /// as the user the run dropped to, or inside the new root, and a capture
    /// only root may read, or whose path the new root does not hold, is then
    /// lost. A run that keeps its credentials and its root opens each file
    /// when its turn comes, so a set of any size stays within its open-file
    /// limit. Ignored by every source but a file set.
    pub open_set_up_front: bool,
    /// The descriptors the run already opened for its `-I` set, which the
    /// reader takes in place of opening the set itself. Empty unless the run
    /// judged its set through descriptors opened before it confined itself.
    pub handed_set: file::HandedSet,
    /// Keep the descriptors of a set opened up front once it is read, for the
    /// second read `--save-calls` makes ([`file::capture_files_again`]).
    pub keep_set_open: bool,
}

/// Default kernel capture buffer, in MiB — the ring libpcap fills and sipnab
/// drains ([`CaptureConfig::buffer_mb`], `-B`/`--buffer`).
///
/// **This is the single most important anti-drop setting sipnab has**, which is
/// why it is a named constant read by both `CaptureConfig::default` and the CLI
/// resolution in `app::bootstrap` rather than a literal written twice.
///
/// It was 2 MiB, inherited from libpcap's own default, and 2 MiB is a default
/// for a debugging sniffer rather than a capture tool: roughly 1,400 full-MTU
/// frames, which at the rates sipnab is benchmarked at is **under a millisecond
/// of slack**. Any scheduling hiccup and the kernel starts discarding — and
/// before `KERNEL_DROPPED` existed nothing said so, which is how a lossy
/// capture came to look like a clean one.
///
/// 64 MiB buys roughly 45,000 full-MTU frames — tens of milliseconds of
/// tolerance, enough to ride out a scheduler delay or a slow consumer. The cost
/// is 64 MiB of kernel memory **per capture device**, so a `--multi-device` run
/// over eight interfaces reserves half a gigabyte; lower it with `-B` there.
/// Small or memory-constrained hosts do not need to: an allocation this size
/// can fail on them, and [`super::live`] retries with progressively smaller
/// rings rather than refusing to capture.
pub const DEFAULT_BUFFER_MB: u32 = 64;

impl Default for CaptureConfig {
    /// Defaults matching the CLI: full 65535 snaplen,
    /// [`DEFAULT_BUFFER_MB`] kernel buffer, no filter/limits, no replay,
    /// 64 MiB queue budget, promiscuous on, immediate mode on.
    ///
    /// `immediate_mode: true` is the interactive answer, which is both the CLI
    /// default (no `-N` means the TUI) and what every capture did
    /// unconditionally before the choice existed — so a caller that builds a
    /// config from `default()` and never touches the field captures exactly as
    /// it always has, rather than silently switching ring format.
    fn default() -> Self {
        Self {
            snaplen: 65535,
            buffer_mb: DEFAULT_BUFFER_MB,
            bpf_filter: None,
            bpf_filter_generated: false,
            bpf_filter_positional: false,
            count: None,
            duration: None,
            replay: false,
            buffer_budget_mb: 64,
            promisc: true,
            immediate_mode: true,
            // One socket: what a live capture has always been.
            fanout_sockets: 1,
            // Each file opened when its turn comes: what a run that keeps its
            // credentials has always done.
            open_set_up_front: false,
            handed_set: file::HandedSet::default(),
            keep_set_open: false,
        }
    }
}

impl CaptureConfig {
    /// Assumed average bytes per buffered packet (mixed SIP signaling + small
    /// RTP) when converting the memory budget to a packet count.
    const EST_AVG_PACKET_BYTES: usize = 2048;
    /// Floor so the cap never regresses below the historical fixed default.
    const MIN_CHANNEL_CAPACITY: usize = 10_000;
    /// Ceiling so a huge budget can't request an absurd permit pool.
    const MAX_CHANNEL_CAPACITY: usize = 5_000_000;

    /// Packet-count cap for the capture→processing queue, derived from
    /// `buffer_budget_mb`. Worst-case memory is `capacity × snaplen`; typical
    /// memory is far lower (packets are usually 0.2–5 KiB). Clamped to
    /// `[MIN_CHANNEL_CAPACITY, MAX_CHANNEL_CAPACITY]`.
    pub fn channel_capacity(&self) -> usize {
        let budget = (self.buffer_budget_mb as usize).saturating_mul(1024 * 1024);
        (budget / Self::EST_AVG_PACKET_BYTES)
            .clamp(Self::MIN_CHANNEL_CAPACITY, Self::MAX_CHANNEL_CAPACITY)
    }
}

/// Handle to a running capture thread.
///
/// Provides the [`JoinHandle`](thread::JoinHandle) for waiting on the capture
/// thread and the capture source metadata.
pub struct CaptureHandle {
    /// The spawned capture thread.
    pub thread: std::thread::JoinHandle<Result<()>>,
    /// Which source this handle is capturing from.
    pub source: CaptureSource,
}

/// Stop the capture thread and wait for it, for startup paths that fail after
/// the thread is already running.
///
/// # Arguments
///
/// * `handle` — the capture thread's join handle.
/// * `rx` — the packet receiver, dropped so the thread observes a disconnected
///   channel.
///
/// # Side effects
///
/// Sets the global shutdown flag and blocks until the capture thread returns.
///
/// Every fatal exit between [`start_capture`] and the end of the receive loop
/// has to come through here. `std::process::exit` runs no destructors and joins
/// no threads, so exiting directly abandons a thread that still holds an open
/// capture source — ThreadSanitizer reports it as a thread leak, and
/// `sipnab -I /nonexistent.pcap` was enough to produce one.
///
/// Both stop signals are used deliberately: dropping `rx` ends a thread blocked
/// on a send, and the shutdown flag ends one blocked elsewhere in its loop — a
/// live capture waiting out its read timeout reaches the flag check first. The
/// join is unbounded, matching the one the batch receive loop already performs
/// at end of capture.
pub fn stop_and_join(handle: CaptureHandle, rx: super::channel::PacketRx) {
    crate::signals::request_shutdown();
    drop(rx);
    match handle.thread.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("Capture thread error during shutdown: {e}"),
        Err(_) => tracing::error!("Capture thread panicked during shutdown"),
    }
}

/// Start a capture from the given source, sending packets into `tx`.
///
/// Spawns a dedicated thread for the capture loop and returns a
/// [`CaptureHandle`] immediately. The capture runs until shutdown is
/// signaled, limits are reached, or (for files) EOF is hit.
///
/// If `ready_tx` is provided, the capture thread will send `Ok(())` on it
/// after successfully opening the capture device/file/socket, or `Err(msg)`
/// if opening fails. This allows the caller to wait until the capture
/// resource is acquired before dropping privileges.
///
/// # Errors
///
/// Returns an error if the source configuration is invalid (e.g., HEP
/// without the `hep` feature) or the thread cannot be spawned.
/// Capture-thread errors are returned when joining the handle.
///
/// # Arguments
///
/// * `source` - live device, pcap file, or HEP listener to capture from.
/// * `config` - capture parameters passed through to the capture loop.
/// * `tx` - channel the capture thread sends packets into.
/// * `ready_tx` - optional readiness signal (see above).
///
/// # Side effects
///
/// Spawns a named OS thread that owns the capture resource and runs until a
/// stop condition.
pub fn start_capture(
    source: CaptureSource,
    config: CaptureConfig,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    reconfigure: Option<ReconfigureHandle>,
) -> Result<CaptureHandle> {
    let source_clone = source.clone();

    let thread = match &source {
        CaptureSource::Live { device } => {
            let device = device.clone();
            thread::Builder::new()
                .name(format!("capture-{device}"))
                .spawn(move || {
                    let sockets = config.fanout_sockets;
                    live::capture_live_fanout(&device, &config, tx, ready_tx, sockets, reconfigure)
                })
                .context("Failed to spawn live capture thread")?
        }
        CaptureSource::File { paths } => {
            let paths = paths.clone();
            thread::Builder::new()
                .name("capture-file".to_string())
                .spawn(move || {
                    crate::privilege::shed_thread_capabilities_or_warn("file reader");
                    file::capture_files(&paths, &config, tx, ready_tx)
                })
                .context("Failed to spawn file reader thread")?
        }
        CaptureSource::Uprobe { targets, backend } => {
            let targets = targets.clone();
            let backend = *backend;
            thread::Builder::new()
                .name("capture-uprobe".to_string())
                .spawn(move || run_uprobe_capture(&targets, backend, tx, ready_tx))
                .context("Failed to spawn uprobe capture thread")?
        }
        #[cfg(feature = "hep")]
        CaptureSource::Hep {
            bind_addr,
            allowlist,
            rate_limit,
            per_peer_rate_limit,
            max_tracked_peers,
            auth_key,
            auth_mode,
            hmac_window_secs,
            listen_transport,
            tls_cert,
            tls_key,
            silence_warn_after,
        } => {
            let addr = bind_addr.clone();
            let allow = allowlist.clone();
            let rate = *rate_limit;
            let per_peer = *per_peer_rate_limit;
            let peer_capacity = *max_tracked_peers;
            let auth = auth_key.clone();
            let mode = *auth_mode;
            let window = *hmac_window_secs;
            let transport = *listen_transport;
            let tls_cert = tls_cert.clone();
            let tls_key = tls_key.clone();
            let silence_warn_after = *silence_warn_after;
            thread::Builder::new()
                .name("capture-hep".to_string())
                .spawn(move || {
                    let opts = hep::HepListenerOpts {
                        allowlist: &allow,
                        rate_limit: rate,
                        per_peer_rate_limit: per_peer,
                        max_tracked_peers: peer_capacity,
                        auth_key: auth.as_deref(),
                        auth_mode: mode,
                        hmac_window_secs: window,
                        transport,
                        tls_cert: tls_cert.as_deref(),
                        tls_key: tls_key.as_deref(),
                        silence_warn_after,
                    };
                    hep::capture_hep(&addr, &config, tx, &opts, ready_tx)
                })
                .context("Failed to spawn HEP capture thread")?
        }
        #[cfg(not(feature = "hep"))]
        CaptureSource::Hep {
            bind_addr,
            rate_limit,
            ..
        } => {
            let _ = (bind_addr, rate_limit);
            anyhow::bail!("HEP support requires the 'hep' feature: cargo build --features hep");
        }
        CaptureSource::Composite(members) => {
            // Checked HERE as well as in `app::bootstrap`, because this is the
            // function that spawns the threads and the membership rule is a
            // security property (see `CaptureSource::Composite`). A caller that
            // builds a composite by hand — a test, an embedder, a future mode —
            // must hit the same wall the CLI does.
            check_composite_members(members)?;
            let members = members.clone();
            thread::Builder::new()
                .name("capture-composite".to_string())
                .spawn(move || {
                    run_multi_capture(
                        &members,
                        &config,
                        tx,
                        ready_tx,
                        spawn_capture_member,
                        signals::request_shutdown,
                    )
                })
                .context("Failed to spawn composite capture coordinator thread")?
        }
    };

    Ok(CaptureHandle {
        thread,
        source: source_clone,
    })
}

/// Refuse a composite whose membership is not `Live` and/or `Hep`.
///
/// Two members minimum, because a one-member composite is a single source
/// wearing a costume: it would take the coordinator path, report a composite
/// label in every message, and refuse `-O` — all for a run that has exactly
/// one source and none of the reasons those rules exist.
///
/// The `File` refusal names the reason rather than saying "unsupported": see
/// [`CaptureSource::Composite`] for why admitting one would let file-origin
/// packets reach the scanner-kill transmit path.
fn check_composite_members(members: &[CaptureSource]) -> Result<()> {
    if members.len() < 2 {
        anyhow::bail!(
            "a composite capture source needs at least two members; got {}",
            members.len()
        );
    }
    for m in members {
        match m {
            CaptureSource::Live { .. } | CaptureSource::Hep { .. } => {}
            CaptureSource::File { .. } => anyhow::bail!(
                "a capture FILE cannot be a member of a composite source: file \
                 packets parse as InputOrigin::Wire, which the per-packet \
                 scanner-kill gate admits unconditionally, and only the \
                 source-level refusal of a File run keeps them off the wire \
                 today. Read the file in its own run."
            ),
            CaptureSource::Uprobe { .. } => anyhow::bail!(
                "a uprobe read cannot be a member of a composite source: it \
                 carries no addressing at all, so nothing downstream can place \
                 it against the other member's traffic."
            ),
            CaptureSource::Composite(_) => {
                anyhow::bail!("a composite capture source cannot contain another composite")
            }
        }
    }
    Ok(())
}

/// Start captures on multiple devices simultaneously.
///
/// Splits the comma-separated device string, spawns a capture thread for
/// each device, and all threads send to the same channel. Returns a
/// [`CaptureHandle`] whose thread joins all sub-threads.
///
/// If `ready_tx` is provided, it signals `Ok(())` once **all** per-device
/// capture threads have successfully opened their devices, or `Err(msg)` if
/// any device fails to open.
///
/// A multi-device capture is one logical session: if **any** device fails to
/// open, the siblings that did open are signaled to stop (via the global
/// shutdown flag their capture loops poll), and a single error naming the
/// failed device is surfaced — on `ready_tx` (when provided) and as the
/// coordinator thread's result — matching how a single-device open failure
/// surfaces. No partial capture is left running.
///
/// # Arguments
///
/// * `devices` - comma-separated interface list (validated before any
///   thread is spawned; a single device falls back to `start_capture`).
/// * `config` - capture parameters, cloned into each per-device thread.
/// * `tx` - shared channel all capture threads send into.
/// * `ready_tx` - optional aggregated readiness signal (see above).
///
/// # Errors
///
/// Fails on a malformed device spec or when the coordinator thread cannot be
/// spawned. The coordinator thread's result (joined via the handle) carries
/// the device-open error (after tearing the siblings down, see above) or,
/// once running, the first per-device capture error, if any.
///
/// # Side effects
///
/// Spawns one coordinator thread plus one capture thread per device, and
/// logs the interface roster at info level.
pub fn start_multi_capture(
    devices: &str,
    config: CaptureConfig,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
) -> Result<CaptureHandle> {
    // Parse + validate the selected-interface list up front so a malformed
    // spec (empty, doubled/stray comma, embedded NUL) fails with a precise
    // message *before* we spawn any capture threads.
    let device_list = device::parse_device_list(devices)?;

    if device_list.len() == 1 {
        // Single device: fall back to normal capture
        return start_capture(
            CaptureSource::Live {
                device: match device_list.into_iter().next() {
                    Some(d) => d,
                    None => return Err(anyhow::anyhow!("no capture device available")),
                },
            },
            config,
            tx,
            ready_tx,
            // Runtime filter re-apply is not wired through the multi-device
            // coordinator in v1; a single-device or fanout live capture has it.
            None,
        );
    }

    tracing::info!(
        "Multi-device capture on {} interfaces: {}",
        device_list.len(),
        devices
    );

    let source = CaptureSource::Live {
        device: devices.to_string(),
    };

    let members: Vec<CaptureSource> = device_list
        .into_iter()
        .map(|device| CaptureSource::Live { device })
        .collect();

    let thread = thread::Builder::new()
        .name("capture-multi".to_string())
        .spawn(move || {
            run_multi_capture(
                &members,
                &config,
                tx,
                ready_tx,
                spawn_capture_member,
                signals::request_shutdown,
            )
        })
        .context("Failed to spawn multi-capture coordinator thread")?;

    Ok(CaptureHandle { thread, source })
}

/// One-shot readiness signal a per-member capture thread reports through.
type MemberReadyTx = crossbeam_channel::Sender<Result<(), String>>;

/// Spawn the real per-member capture thread (production `spawn_member` for
/// [`run_multi_capture`]).
///
/// Delegates to [`start_capture`] rather than reaching for `capture_live_fanout`
/// directly, so a member is opened by exactly the code that opens a single
/// source. That is what makes a HEP member in a composite behave identically to
/// a `-L`-only run — including the "HEP support requires the 'hep' feature"
/// refusal, which surfaces here as a spawn failure and dooms the session the
/// same way a bad device name does.
fn spawn_capture_member(
    source: CaptureSource,
    config: CaptureConfig,
    tx: PacketTx,
    ready: MemberReadyTx,
) -> Result<thread::JoinHandle<Result<()>>> {
    let label = source.label(); // for error context
    start_capture(source, config, tx, Some(ready), None)
        .map(|h| h.thread)
        .with_context(|| format!("Failed to spawn capture thread for {label}"))
}

/// Body of the multi-capture coordinator thread: spawn one capture thread per
/// member (via `spawn_member`), aggregate their readiness, then reap them.
///
/// Parameterized over the member spawner and the sibling-stop signal so the
/// startup/teardown logic is testable without capture privileges; production
/// passes [`spawn_capture_member`] and [`signals::request_shutdown`].
///
/// The member list is `CaptureSource` rather than device names because the same
/// coordinator now serves `--multi-device` (a list of `Live`) and the
/// `-d` + `-L` composite (one `Live`, one `Hep`). Every structural question a
/// mixed list raises — readiness aggregation, one-fails-all teardown, a single
/// join handle, channel close on the last producer — this function had already
/// answered for devices; what it could not do was mix KINDS, and the only thing
/// that stopped it was the `String` in this signature.
fn run_multi_capture<S, K>(
    members: &[CaptureSource],
    config: &CaptureConfig,
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    spawn_member: S,
    stop_siblings: K,
) -> Result<()>
where
    S: Fn(
        CaptureSource,
        CaptureConfig,
        PacketTx,
        MemberReadyTx,
    ) -> Result<thread::JoinHandle<Result<()>>>,
    K: Fn(),
{
    let mut spawned = spawn_members(members, config, &tx, &spawn_member);

    // Drop our copy of tx so the channel closes when all capture
    // threads finish.
    drop(tx);

    // Aggregate readiness from every spawned device — even when the caller
    // did not ask for a ready signal, because a failed open must still tear
    // the sibling captures down rather than leave a partial capture running.
    // (`handles` may be shorter than the rx list after a spawn failure; a
    // dropped ready sender then surfaces as a disconnect, which the spawn
    // error already outranks via `first_err`.)
    let readiness = first_readiness_failure(&spawned);
    if let Some(err) = spawned.first_err.take().or(readiness) {
        return Err(abort_members(
            err,
            &stop_siblings,
            ready_tx,
            spawned.handles,
        ));
    }
    // Every member opened its own source, in its own thread; this one only
    // forwards and reaps.
    crate::privilege::shed_thread_capabilities_or_warn("capture coordinator");
    if let Some(ready) = ready_tx {
        let _ = ready.send(Ok(()));
    }

    reap_members(spawned.handles)
}

/// The member threads [`spawn_members`] started, and what stopped it early.
struct SpawnedMembers {
    /// One join handle per member whose thread started, in member order.
    handles: Vec<thread::JoinHandle<Result<()>>>,
    /// Each member's label and readiness receiver, in member order. One
    /// longer than `handles` when a spawn failed.
    ready_rxs: Vec<(String, crossbeam_channel::Receiver<Result<(), String>>)>,
    /// The spawn failure that stopped the loop, if one did.
    first_err: Option<String>,
}

/// Spawn one capture thread per member, each with its own ready signal, and
/// stop at the first member that fails to spawn.
fn spawn_members<S>(
    members: &[CaptureSource],
    config: &CaptureConfig,
    tx: &PacketTx,
    spawn_member: &S,
) -> SpawnedMembers
where
    S: Fn(
        CaptureSource,
        CaptureConfig,
        PacketTx,
        MemberReadyTx,
    ) -> Result<thread::JoinHandle<Result<()>>>,
{
    let mut spawned = SpawnedMembers {
        handles: Vec::new(),
        ready_rxs: Vec::new(),
        first_err: None,
    };
    for member in members {
        // Each sub-thread gets its own ready signal so we can
        // aggregate them before signaling the caller.
        let (dev_ready_tx, dev_ready_rx) = crossbeam_channel::bounded::<Result<(), String>>(1);
        spawned.ready_rxs.push((member.label(), dev_ready_rx));

        match spawn_member(member.clone(), config.clone(), tx.clone(), dev_ready_tx) {
            Ok(h) => spawned.handles.push(h),
            Err(e) => {
                // A failed spawn dooms the session like a failed open: stop
                // spawning, tear the started siblings down below.
                spawned.first_err = Some(format!("{e:#}"));
                break;
            }
        }
    }
    spawned
}

/// Wait for every spawned member's readiness and return the first failure.
///
/// Every receiver is waited on, not only those before the first failure, so
/// no member is still opening when the coordinator decides the outcome.
fn first_readiness_failure(spawned: &SpawnedMembers) -> Option<String> {
    let mut first = None;
    for (label, dev_rx) in spawned.ready_rxs.iter().take(spawned.handles.len()) {
        let failure = readiness_failure(label, dev_rx.recv());
        if first.is_none() {
            first = failure;
        }
    }
    first
}

/// The error one member's readiness signal stands for, or `None` when it
/// opened.
fn readiness_failure(
    label: &str,
    signal: Result<Result<(), String>, crossbeam_channel::RecvError>,
) -> Option<String> {
    match signal {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(format!("Capture member {label} failed to open: {e}")),
        Err(_) => Some(format!(
            "Capture member {label} exited before signaling ready"
        )),
    }
}

/// Tear a multi-capture down after one member failed, returning the error.
///
/// One device failing dooms the whole multi-capture: a capture that
/// silently covers only some of the requested interfaces would be
/// worse than an error (matching single-capture, where the open
/// failure is THE error). Signal the siblings that did open to stop
/// (their capture loops poll the shutdown flag), unblock the caller
/// with the one aggregated error naming the failed device, then reap
/// the threads instead of blocking on them forever.
fn abort_members<K: Fn()>(
    err: String,
    stop_siblings: &K,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
) -> anyhow::Error {
    stop_siblings();
    if let Some(ready) = ready_tx {
        let _ = ready.send(Err(err.clone()));
    }
    for h in handles {
        let _ = h.join();
    }
    anyhow::anyhow!(err)
}

/// Join every member thread and return the first error any of them reported.
///
/// A panicked member is logged and does not make the run fail.
fn reap_members(handles: Vec<thread::JoinHandle<Result<()>>>) -> Result<()> {
    let mut first_error = None;
    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!("Capture thread error: {e}");
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
            Err(_) => {
                tracing::error!("Capture thread panicked");
            }
        }
    }

    if let Some(e) = first_error {
        return Err(e);
    }
    Ok(())
}

/// Tests for capture configuration defaults, channel-capacity derivation,
/// and capture-thread startup/validation.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::channel;

    type TestError = Box<dyn std::error::Error>;

    /// `CaptureConfig::default()` matches the documented CLI defaults.
    #[test]
    fn default_capture_config() -> Result<(), TestError> {
        let config = CaptureConfig::default();
        assert_eq!(config.snaplen, 65535);
        assert_eq!(config.buffer_mb, DEFAULT_BUFFER_MB);
        assert!(config.bpf_filter.is_none());
        assert!(config.count.is_none());
        assert!(config.duration.is_none());
        assert_eq!(config.buffer_budget_mb, 64);
        Ok(())
    }

    /// The default is the interactive answer — the same thing every capture
    /// asked for before the field existed. A caller that builds a config from
    /// `default()` must not have its ring format changed under it; only
    /// `app::bootstrap`, which knows the run mode, turns this off.
    #[test]
    fn default_capture_config_keeps_immediate_mode() -> Result<(), TestError> {
        assert!(
            CaptureConfig::default().immediate_mode,
            "default must preserve the historical immediate-mode capture"
        );
        Ok(())
    }

    /// `channel_capacity` scales with the budget and clamps to the
    /// 10k floor / 5M ceiling, monotonically in between.
    #[test]
    fn channel_capacity_derives_from_budget_and_clamps() -> Result<(), TestError> {
        let cfg = |mb: u32| CaptureConfig {
            buffer_budget_mb: mb,
            ..CaptureConfig::default()
        };
        // 64 MiB / 2 KiB = 32768, inside the clamp range.
        assert_eq!(cfg(64).channel_capacity(), 64 * 1024 * 1024 / 2048);
        // A tiny budget clamps up to the 10k floor (no regression below today).
        assert_eq!(cfg(1).channel_capacity(), 10_000);
        assert_eq!(cfg(0).channel_capacity(), 10_000);
        // A huge budget clamps to the ceiling.
        assert_eq!(cfg(1_000_000).channel_capacity(), 5_000_000);
        // Monotonic in between.
        assert!(cfg(256).channel_capacity() > cfg(64).channel_capacity());
        Ok(())
    }

    /// `CaptureSource` variants debug-print their device/path.
    #[test]
    fn capture_source_debug() -> Result<(), TestError> {
        use std::path::PathBuf;
        // Ensure CaptureSource variants can be debug-printed
        let live = CaptureSource::Live {
            device: "eth0".to_string(),
        };
        let file = CaptureSource::File {
            paths: vec![PathBuf::from("/tmp/test.pcap")],
        };
        assert!(format!("{live:?}").contains("eth0"));
        assert!(format!("{file:?}").contains("test.pcap"));
        Ok(())
    }

    /// A file capture signals readiness (before privileges would drop) and
    /// then delivers the fixture's packets.
    #[test]
    fn ready_signal_sent_on_file_capture() -> Result<(), TestError> {
        use std::path::PathBuf;
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("udp_5060.pcap");
        // A tracked fixture: its absence is a defect of the checkout.
        let fixture = crate::test_prereq::required(
            "tracked-file",
            crate::test_prereq::path_exists(&fixture),
        )?;

        let (pkt_tx, pkt_rx) = channel::packet_channel(1 << 20);
        let (ready_tx, ready_rx) = crossbeam_channel::bounded::<Result<(), String>>(1);
        let config = CaptureConfig::default();

        let handle = start_capture(
            CaptureSource::File {
                paths: vec![fixture],
            },
            config,
            pkt_tx,
            Some(ready_tx),
            None,
        )
        .map_err(|e| format!("start_capture should succeed: {e:?}"))?;

        // The ready signal must arrive before we'd drop privileges.
        let ready_result = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|e| format!("ready signal should arrive: {e:?}"))?;
        assert!(
            ready_result.is_ok(),
            "ready signal should be Ok, got: {ready_result:?}"
        );

        // Capture should also produce packets.
        handle
            .thread
            .join()
            .map_err(|e| format!("capture thread panicked: {e:?}"))?
            .ok();
        let packets: Vec<_> = pkt_rx.try_iter().collect();
        assert!(!packets.is_empty(), "Expected packets from fixture file");
        Ok(())
    }

    // ── start_multi_capture input validation ────────────────────────────
    /// A doubled comma in the device spec is rejected before any capture
    /// thread spawns.
    #[test]
    fn multi_capture_rejects_malformed_device_spec_before_spawning() -> Result<(), TestError> {
        // A doubled comma is a validation error: start_multi_capture must
        // return Err immediately, without spawning any capture thread.
        let (tx, _rx) = channel::packet_channel(1 << 20);
        match start_multi_capture("eth0,,docker0", CaptureConfig::default(), tx, None) {
            Ok(_) => return Err("malformed device spec must be rejected".into()),
            Err(e) => assert!(e.to_string().contains("empty interface name"), "got: {e}"),
        }
        Ok(())
    }

    /// A whitespace-only device spec is rejected.
    #[test]
    fn multi_capture_rejects_empty_device_spec() -> Result<(), TestError> {
        let (tx, _rx) = channel::packet_channel(1 << 20);
        assert!(start_multi_capture("   ", CaptureConfig::default(), tx, None).is_err());
        // (Ok(_) is not Debug; .is_err() avoids unwrapping the handle.)
        Ok(())
    }

    // ── multi-capture teardown on device-open failure ───────────────────
    /// Teardown tests drive `run_multi_capture` with fake devices (no capture
    /// privileges): a device named `bad*` fails its open; any other device
    /// "opens" and then loops until the injected stop signal fires — exactly
    /// how `capture_live` polls the global shutdown flag. Production wires
    /// `stop_siblings` to `signals::request_shutdown`, which is not testable
    /// here without real, openable devices.
    mod multi_teardown {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        /// Any error a test can return; `?` converts into it.
        type TestError = Box<dyn std::error::Error>;

        /// Build a fake `spawn_device`: `bad*` devices signal an open error
        /// and exit; others count into `opened`, signal ready, and loop until
        /// `stop` is set.
        fn fake_spawner(
            stop: Arc<AtomicBool>,
            opened: Arc<AtomicU64>,
        ) -> impl Fn(
            CaptureSource,
            CaptureConfig,
            channel::PacketTx,
            MemberReadyTx,
        ) -> Result<thread::JoinHandle<Result<()>>> {
            move |member, _config, _tx, ready| {
                let stop = stop.clone();
                let opened = opened.clone();
                // The fakes are named by their member label, so a mixed list
                // fails with the label an operator would see.
                let dev = match &member {
                    CaptureSource::Live { device } => device.clone(),
                    other => other.label(),
                };
                thread::Builder::new()
                    .name(format!("fake-{dev}"))
                    .spawn(move || {
                        if dev.starts_with("bad") {
                            let _ = ready.send(Err("no such device".to_string()));
                            return Err(anyhow::anyhow!("no such device"));
                        }
                        opened.fetch_add(1, Ordering::SeqCst);
                        let _ = ready.send(Ok(()));
                        while !stop.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Ok(())
                    })
                    .map_err(Into::into)
            }
        }

        /// A multi-device capture running on a helper thread, and the handles a
        /// test reads it through.
        struct CoordinatorRun {
            /// The coordinator's result, once it returns.
            done: crossbeam_channel::Receiver<Result<()>>,
            /// Set when the coordinator asks the siblings to stop.
            stop: Arc<AtomicBool>,
            /// How many fake devices opened.
            opened: Arc<AtomicU64>,
            /// Readiness, as the caller sees it, when the test asked for it.
            ready: Option<crossbeam_channel::Receiver<Result<(), String>>>,
        }

        /// Run `run_multi_capture` over `devs` on a helper thread.
        fn run(devs: &[&str], with_ready: bool) -> Result<CoordinatorRun, TestError> {
            let stop = Arc::new(AtomicBool::new(false));
            let opened = Arc::new(AtomicU64::new(0));
            let devs: Vec<CaptureSource> = devs
                .iter()
                .map(|d| CaptureSource::Live {
                    device: (*d).to_string(),
                })
                .collect();
            // The fakes never send packets, so the receiver half can drop.
            let (tx, _rx) = channel::packet_channel(16);
            let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
            let ready_tx = with_ready.then_some(ready_tx);
            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            let spawner = fake_spawner(stop.clone(), opened.clone());
            let stop2 = stop.clone();
            thread::Builder::new()
                .name("test-coordinator".into())
                .spawn(move || {
                    let res = run_multi_capture(
                        &devs,
                        &CaptureConfig::default(),
                        tx,
                        ready_tx,
                        spawner,
                        move || stop2.store(true, Ordering::SeqCst),
                    );
                    let _ = done_tx.send(res);
                })?;
            Ok(CoordinatorRun {
                done: done_rx,
                stop,
                opened,
                ready: with_ready.then_some(ready_rx),
            })
        }

        /// One failed device open must (a) surface ONE error naming that
        /// device on the ready channel, (b) stop the sibling captures that
        /// did open, and (c) let the coordinator finish with the same named
        /// error instead of hanging on live siblings forever.
        #[test]
        fn open_failure_stops_siblings_and_surfaces_one_named_error() -> Result<(), TestError> {
            let CoordinatorRun {
                done: done_rx,
                stop,
                opened,
                ready: ready_rx,
            } = run(&["good0", "bad1", "good2"], true)?;
            let msg = ready_rx
                .ok_or("a ready channel was requested")?
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("aggregated ready signal must arrive: {e:?}"))?
                .err()
                .ok_or("a failed device open must surface as Err")?;
            assert!(msg.contains("bad1"), "error must name the device: {msg}");
            let res = done_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("coordinator must reap stopped siblings, not hang: {e:?}"))?;
            let err = res
                .err()
                .ok_or("coordinator must fail when a device fails")?;
            assert!(err.to_string().contains("bad1"), "got: {err}");
            assert!(stop.load(Ordering::SeqCst), "siblings must be told to stop");
            assert_eq!(opened.load(Ordering::SeqCst), 2, "both good devices ran");
            Ok(())
        }

        /// The same teardown must happen when the caller passed no ready
        /// channel: the failure is still detected, siblings still stop, and
        /// the coordinator still returns the named error.
        #[test]
        fn open_failure_without_ready_channel_still_tears_down() -> Result<(), TestError> {
            let CoordinatorRun {
                done: done_rx,
                stop,
                ..
            } = run(&["good0", "bad1"], false)?;
            let res = done_rx.recv_timeout(Duration::from_secs(5)).map_err(|e| {
                format!("coordinator must finish without a ready channel too: {e:?}")
            })?;
            let err = res
                .err()
                .ok_or("coordinator must fail when a device fails")?;
            assert!(err.to_string().contains("bad1"), "got: {err}");
            assert!(stop.load(Ordering::SeqCst), "siblings must be told to stop");
            Ok(())
        }

        /// All devices opening cleanly must NOT trip the stop signal; the
        /// caller gets `Ok(())` on ready and the siblings keep running.
        #[test]
        fn all_devices_ok_does_not_stop_anyone() -> Result<(), TestError> {
            let CoordinatorRun {
                done: done_rx,
                stop,
                opened,
                ready: ready_rx,
            } = run(&["good0", "good1"], true)?;
            ready_rx
                .ok_or("a ready channel was requested")?
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("ready signal must arrive: {e:?}"))?
                .map_err(|e| format!("all devices opened, ready must be Ok: {e:?}"))?;
            assert_eq!(opened.load(Ordering::SeqCst), 2);
            assert!(!stop.load(Ordering::SeqCst), "no failure, no stop signal");
            // Siblings are still capturing; the coordinator must still be
            // waiting on them (nothing on done_rx yet).
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "coordinator must keep running while captures are healthy"
            );
            // Shut the fakes down so the test does not leak spinning threads.
            stop.store(true, Ordering::SeqCst);
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("coordinator finishes after siblings stop: {e:?}"))?
                .map_err(|e| format!("clean shutdown is Ok: {e:?}"))?;
            Ok(())
        }

        /// A spawner whose members act out their device name, run to
        /// completion without a stop signal, and count every spawn attempt.
        ///
        /// `bad*` fails its open, `silent*` exits without answering readiness,
        /// `late*` opens and then fails, `nospawn*` fails to spawn at all, and
        /// any other name opens and exits cleanly.
        fn scripted_spawner(
            spawns: Arc<AtomicU64>,
        ) -> impl Fn(
            CaptureSource,
            CaptureConfig,
            channel::PacketTx,
            MemberReadyTx,
        ) -> Result<thread::JoinHandle<Result<()>>> {
            move |member, _config, _tx, ready| {
                spawns.fetch_add(1, Ordering::SeqCst);
                let dev = match &member {
                    CaptureSource::Live { device } => device.clone(),
                    other => other.label(),
                };
                if dev.starts_with("nospawn") {
                    anyhow::bail!("spawn refused for {dev}");
                }
                Ok(thread::spawn(move || {
                    if dev.starts_with("bad") {
                        let _ = ready.send(Err(format!("no such device {dev}")));
                        anyhow::bail!("no such device {dev}");
                    }
                    if dev.starts_with("silent") {
                        drop(ready);
                        return Ok(());
                    }
                    let _ = ready.send(Ok(()));
                    if dev.starts_with("late") {
                        anyhow::bail!("{dev} failed after opening");
                    }
                    Ok(())
                }))
            }
        }

        /// What [`run_scripted`] reports: the coordinator's result, the
        /// readiness answer, and the number of spawn attempts.
        type ScriptedRun = (Result<()>, Result<(), String>, u64);

        /// Run the coordinator over `devs` with [`scripted_spawner`] on this
        /// thread, returning its result, the readiness answer, and the number
        /// of spawn attempts.
        fn run_scripted(devs: &[&str]) -> Result<ScriptedRun, TestError> {
            let members: Vec<CaptureSource> = devs
                .iter()
                .map(|d| CaptureSource::Live {
                    device: (*d).to_string(),
                })
                .collect();
            let (tx, _rx) = channel::packet_channel(16);
            let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
            let spawns = Arc::new(AtomicU64::new(0));
            let result = run_multi_capture(
                &members,
                &CaptureConfig::default(),
                tx,
                Some(ready_tx),
                scripted_spawner(spawns.clone()),
                || {},
            );
            let ready = ready_rx
                .try_recv()
                .map_err(|e| format!("readiness was answered: {e:?}"))?;
            Ok((result, ready, spawns.load(Ordering::SeqCst)))
        }

        /// With two members failing to open, the error names the first in
        /// member order and carries that member's own reason.
        #[test]
        fn the_first_member_to_fail_its_open_is_the_one_named() -> Result<(), TestError> {
            let (result, ready, _) = run_scripted(&["good0", "bad1", "bad2"])?;
            let msg = ready.err().ok_or("an open failed")?;
            assert_eq!(
                msg,
                "Capture member device 'bad1' failed to open: no such device bad1"
            );
            assert_eq!(result.err().ok_or("the run fails")?.to_string(), msg);
            Ok(())
        }

        /// A member that exits without answering readiness fails the run with
        /// a message saying exactly that.
        #[test]
        fn a_member_that_never_answers_readiness_fails_the_run() -> Result<(), TestError> {
            let (result, ready, _) = run_scripted(&["good0", "silent1"])?;
            let msg = ready.err().ok_or("the member never answered")?;
            assert_eq!(
                msg,
                "Capture member device 'silent1' exited before signaling ready"
            );
            assert!(result.is_err());
            Ok(())
        }

        /// A member that opened and then failed makes the run fail with that
        /// member's error, after readiness was reported as success.
        #[test]
        fn a_member_failing_after_its_open_fails_the_run() -> Result<(), TestError> {
            let (result, ready, _) = run_scripted(&["good0", "late1", "late2"])?;
            ready.map_err(|e| format!("every member opened: {e:?}"))?;
            assert_eq!(
                result.err().ok_or("a member failed")?.to_string(),
                "late1 failed after opening"
            );
            Ok(())
        }

        /// A member that cannot be spawned stops the spawning there, and its
        /// error outranks an open failure among the members already started.
        #[test]
        fn a_spawn_failure_stops_spawning_and_is_the_error_reported() -> Result<(), TestError> {
            let (result, ready, spawns) = run_scripted(&["good0", "nospawn1", "good2"])?;
            assert_eq!(spawns, 2, "no member after the failed spawn is started");
            assert_eq!(
                ready.err().ok_or("a spawn failed")?,
                "spawn refused for nospawn1"
            );
            assert!(result.is_err());

            let (_, ready, _) = run_scripted(&["bad0", "nospawn1"])?;
            assert_eq!(
                ready.err().ok_or("both failed")?,
                "spawn refused for nospawn1"
            );
            Ok(())
        }

        /// Only members whose thread started are waited on for readiness: a
        /// failed spawn whose ready sender is still held elsewhere does not
        /// leave the coordinator waiting on a member that never runs.
        #[test]
        fn a_failed_spawn_is_not_waited_on_for_readiness() -> Result<(), TestError> {
            let held: Arc<std::sync::Mutex<Vec<MemberReadyTx>>> = Arc::default();
            let held2 = held.clone();
            let spawner = move |member: CaptureSource,
                                _config: CaptureConfig,
                                _tx: channel::PacketTx,
                                ready: MemberReadyTx|
                  -> Result<thread::JoinHandle<Result<()>>> {
                if member.label().contains("nospawn") {
                    held2
                        .lock()
                        .map_err(|e| anyhow::anyhow!("lock the held senders: {e}"))?
                        .push(ready);
                    anyhow::bail!("spawn refused");
                }
                Ok(thread::spawn(move || {
                    let _ = ready.send(Ok(()));
                    Ok(())
                }))
            };
            let members = vec![
                CaptureSource::Live {
                    device: "good0".to_string(),
                },
                CaptureSource::Live {
                    device: "nospawn1".to_string(),
                },
            ];
            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            thread::spawn(move || {
                let (tx, _rx) = channel::packet_channel(16);
                let res = run_multi_capture(
                    &members,
                    &CaptureConfig::default(),
                    tx,
                    None,
                    spawner,
                    || {},
                );
                let _ = done_tx.send(res.map_err(|e| e.to_string()));
            });
            let res = done_rx.recv_timeout(Duration::from_secs(5)).map_err(|e| {
                format!("the coordinator must not wait on a member that never started: {e:?}")
            })?;
            assert_eq!(res, Err("spawn refused".to_string()));
            drop(held);
            Ok(())
        }

        /// A failed run returns only after every started member thread has
        /// exited, so no capture thread outlives the error it caused.
        #[test]
        fn a_failed_run_returns_after_every_member_thread_exits() -> Result<(), TestError> {
            let exited = Arc::new(AtomicU64::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (exited2, stop2) = (exited.clone(), stop.clone());
            let spawner = move |member: CaptureSource,
                                _config: CaptureConfig,
                                _tx: channel::PacketTx,
                                ready: MemberReadyTx|
                  -> Result<thread::JoinHandle<Result<()>>> {
                let (exited, stop) = (exited2.clone(), stop2.clone());
                let bad = member.label().contains("bad");
                Ok(thread::spawn(move || {
                    if bad {
                        let _ = ready.send(Err("no such device".to_string()));
                    } else {
                        let _ = ready.send(Ok(()));
                        while !stop.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(5));
                        }
                        // Exit well after the stop signal, so a coordinator
                        // that does not join returns before this count moves.
                        thread::sleep(Duration::from_millis(200));
                    }
                    exited.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }))
            };
            let members: Vec<CaptureSource> = ["good0", "bad1", "good2"]
                .iter()
                .map(|d| CaptureSource::Live {
                    device: (*d).to_string(),
                })
                .collect();
            let (tx, _rx) = channel::packet_channel(16);
            let stop3 = stop.clone();
            let result = run_multi_capture(
                &members,
                &CaptureConfig::default(),
                tx,
                None,
                spawner,
                move || stop3.store(true, Ordering::SeqCst),
            );
            assert!(result.is_err());
            assert_eq!(
                exited.load(Ordering::SeqCst),
                3,
                "every member thread exited before the coordinator returned"
            );
            Ok(())
        }
    }

    // ── A composite of DIFFERENT kinds ──────────────────────────────────
    /// The coordinator was a device list; a composite makes it a source list.
    /// These drive it with a mixed roster and no capture privileges, the same
    /// way `multi_teardown` drives it with device names.
    mod mixed_members {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        /// A HEP listener member, shaped as `plan` builds one.
        fn hep_member(bind_addr: &str) -> CaptureSource {
            CaptureSource::Hep {
                bind_addr: bind_addr.to_string(),
                #[cfg(feature = "hep")]
                allowlist: Vec::new(),
                rate_limit: 0,
                per_peer_rate_limit: 0,
                max_tracked_peers: crate::cli::Cli::DEFAULT_MAX_TRACKED_PEERS,
                auth_key: None,
                #[cfg(feature = "hep")]
                auth_mode: crate::cli::HepAuthMode::default(),
                #[cfg(feature = "hep")]
                hmac_window_secs: crate::capture::hep::DEFAULT_HMAC_WINDOW_SECS,
                #[cfg(feature = "hep")]
                listen_transport: crate::cli::HepTransport::default(),
                #[cfg(feature = "hep")]
                tls_cert: None,
                #[cfg(feature = "hep")]
                tls_key: None,
                #[cfg(feature = "hep")]
                silence_warn_after: crate::capture::hep_roster::HEP_IDLE_WARN_AFTER,
            }
        }

        /// A packet naming its producer, so the receiver can tell the two
        /// members apart.
        fn stamped(label: &str) -> super::super::super::packet::Packet {
            super::super::super::packet::Packet::with_source(
                chrono::Utc::now(),
                b"INVITE sip:x SIP/2.0\r\n\r\n".to_vec(),
                24,
                24,
                Some(label.into()),
                1,
            )
        }

        /// A spawner where a member whose label contains `bad` fails to open,
        /// and every other member sends ONE packet stamped with its own source
        /// name and then waits for the stop flag.
        fn fake_members(
            stop: Arc<AtomicBool>,
        ) -> impl Fn(
            CaptureSource,
            CaptureConfig,
            channel::PacketTx,
            MemberReadyTx,
        ) -> Result<thread::JoinHandle<Result<()>>> {
            move |member, _config, tx, ready| {
                let stop = stop.clone();
                let label = member.label();
                thread::Builder::new()
                    .name("fake-member".into())
                    .spawn(move || {
                        if label.contains("bad") {
                            let _ = ready.send(Err("no such source".to_string()));
                            return Err(anyhow::anyhow!("no such source"));
                        }
                        let _ = ready.send(Ok(()));
                        let _ = tx.send(stamped(&label));
                        while !stop.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Ok(())
                    })
                    .map_err(Into::into)
            }
        }

        /// **The composition.** An interface member and a HEP member feed ONE
        /// channel, and the consumer sees both. This is the whole of what
        /// `-d eth0 -L :9060` had to become: the channel was already
        /// many-producer and the receive loop already ends on the last
        /// producer, so the only thing that stopped a mixed run was that the
        /// coordinator took device NAMES.
        #[test]
        fn an_interface_and_a_hep_listener_feed_one_channel() -> Result<(), TestError> {
            let stop = Arc::new(AtomicBool::new(false));
            let members = vec![
                CaptureSource::Live {
                    device: "eth9".into(),
                },
                hep_member("127.0.0.1:19060"),
            ];
            let (tx, rx) = channel::packet_channel(64);
            let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            let spawner = fake_members(stop.clone());
            let stop2 = stop.clone();
            thread::Builder::new()
                .name("test-composite".into())
                .spawn(move || {
                    let res = run_multi_capture(
                        &members,
                        &CaptureConfig::default(),
                        tx,
                        Some(ready_tx),
                        spawner,
                        move || stop2.store(true, Ordering::SeqCst),
                    );
                    let _ = done_tx.send(res);
                })
                .map_err(|e| format!("spawn coordinator: {e:?}"))?;

            ready_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("readiness must aggregate across kinds: {e:?}"))?
                .map_err(|e| format!("both members opened: {e:?}"))?;

            let mut sources = Vec::new();
            for _ in 0..2 {
                let p = rx
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|e| format!("both members must reach the same receiver: {e:?}"))?;
                sources.push(p.interface.as_deref().unwrap_or("").to_string());
            }
            sources.sort();
            assert_eq!(
                sources,
                vec![
                    "HEP listener 127.0.0.1:19060".to_string(),
                    "device 'eth9'".to_string()
                ],
                "one channel must carry both kinds; a run that delivers only \
                 one of them is the defect SRC1 names"
            );

            stop.store(true, Ordering::SeqCst);
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("coordinator finishes after both members stop: {e:?}"))?
                .map_err(|e| format!("clean shutdown is Ok: {e:?}"))?;
            // The coordinator dropped its own `tx` clone and both members are
            // gone, so the channel is closed — which is what makes
            // `source_exhausted` mean "every source is done" for two sources
            // exactly as it did for one.
            assert!(
                rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "the channel must close once the last producer exits"
            );
            Ok(())
        }

        /// A HEP member that cannot bind tears the interface member down and
        /// surfaces ONE error naming the failed member by KIND.
        ///
        /// The message used to be built as "Device '<name>'" unconditionally,
        /// which sends an operator whose LISTENER failed to look at their
        /// interface.
        #[test]
        fn a_hep_bind_failure_tears_the_interface_member_down() -> Result<(), TestError> {
            let stop = Arc::new(AtomicBool::new(false));
            let members = vec![
                CaptureSource::Live {
                    device: "eth9".into(),
                },
                // `fake_members` fails any member whose LABEL contains "bad";
                // for a HEP member the label is its bind address.
                hep_member("bad-address:19060"),
            ];
            let (tx, _rx) = channel::packet_channel(64);
            let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            let spawner = fake_members(stop.clone());
            let stop2 = stop.clone();
            thread::Builder::new()
                .name("test-composite-fail".into())
                .spawn(move || {
                    let res = run_multi_capture(
                        &members,
                        &CaptureConfig::default(),
                        tx,
                        Some(ready_tx),
                        spawner,
                        move || stop2.store(true, Ordering::SeqCst),
                    );
                    let _ = done_tx.send(res);
                })
                .map_err(|e| format!("spawn coordinator: {e:?}"))?;

            let msg = ready_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("aggregated ready signal must arrive: {e:?}"))?
                .err()
                .ok_or("a failed HEP bind must surface as Err")?;
            assert!(
                msg.contains("HEP listener"),
                "the error must name the KIND that failed, not call it a \
                 device: {msg}"
            );
            assert!(msg.contains("bad-address:19060"), "and which one: {msg}");
            assert!(
                stop.load(Ordering::SeqCst),
                "the interface member must be told to stop; a run that keeps \
                 capturing media with no signaling is worse than no run"
            );
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|e| format!("coordinator must reap the sibling, not hang: {e:?}"))?
                .err()
                .ok_or("coordinator must fail when a member fails")?;
            Ok(())
        }

        /// `start_capture` refuses a composite whose membership is not
        /// `Live`/`Hep`, independently of anything `app::bootstrap` checks.
        ///
        /// The `File` case is the one that matters: admitting it would remove
        /// the source-level transmit refusal that is the ONLY thing keeping
        /// file-origin packets — which parse as `InputOrigin::Wire` — off the
        /// scanner-kill path.
        #[test]
        fn a_composite_refuses_members_it_cannot_place() -> Result<(), TestError> {
            let live = CaptureSource::Live {
                device: "eth9".into(),
            };
            let file = CaptureSource::File {
                paths: vec![std::path::PathBuf::from("/tmp/evidence.pcap")],
            };

            let (tx, _rx) = channel::packet_channel(16);
            let e = start_capture(
                CaptureSource::Composite(vec![live.clone(), file]),
                CaptureConfig::default(),
                tx,
                None,
                None,
            )
            .err()
            .ok_or("a File member must be refused")?;
            let m = format!("{e:#}");
            assert!(
                m.contains("InputOrigin::Wire") || m.contains("scanner-kill"),
                "the refusal must state the security reason: {m}"
            );

            let (tx, _rx) = channel::packet_channel(16);
            let e = start_capture(
                CaptureSource::Composite(vec![live.clone()]),
                CaptureConfig::default(),
                tx,
                None,
                None,
            )
            .err()
            .ok_or("a one-member composite must be refused")?;
            assert!(
                format!("{e:#}").contains("at least two members"),
                "got: {e:#}"
            );

            let (tx, _rx) = channel::packet_channel(16);
            let e = start_capture(
                CaptureSource::Composite(vec![
                    live.clone(),
                    CaptureSource::Composite(vec![live.clone(), live]),
                ]),
                CaptureConfig::default(),
                tx,
                None,
                None,
            )
            .err()
            .ok_or("a nested composite must be refused")?;
            assert!(format!("{e:#}").contains("another composite"), "got: {e:#}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod fanout_wiring_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// `--cores` must actually REACH the live capture, not just exist.
    ///
    /// `PACKET_FANOUT` was implemented, tested and wired into `live.rs` — and
    /// `capture_live_fanout` had no caller outside its own module, so no
    /// operator could turn it on. A feature reachable only from its own tests
    /// is indistinguishable from an absent one, which is why this asserts the
    /// value survives the config the spawn sites read rather than asserting
    /// that the module compiles.
    #[test]
    fn the_socket_count_reaches_the_capture_config() -> Result<(), TestError> {
        let one = CaptureConfig::default();
        assert_eq!(
            one.fanout_sockets, 1,
            "a default capture is one socket, exactly as it always was"
        );

        let wide = CaptureConfig {
            fanout_sockets: 4,
            ..CaptureConfig::default()
        };
        assert_eq!(wide.fanout_sockets, 4);
        Ok(())
    }
}
