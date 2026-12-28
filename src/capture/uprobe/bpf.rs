// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The host half of the BPF capture backend: load, attach, drain, convert.
//!
//! This is the backend that can answer the question the tracefs one cannot —
//! **who was the peer**. It loads the two programs from [`super`]'s kernel
//! crate, hands them the struct offsets read from the running kernel's BTF,
//! attaches a uprobe per TLS library and one kprobe on `tcp_sendmsg`, and turns
//! every record into the same [`Packet`](crate::capture::packet::Packet) the
//! tracefs reader produces.
//!
//! Loading and attaching the BPF programs needs `aya` and a built object, so
//! this half is Linux only as well as feature-gated: `aya` calls `SYS_bpf`,
//! `SYS_perf_event_open` and `CLOCK_BOOTTIME`, so it does not compile on Apple
//! at all — and `--all-features` reaches this on every platform CI builds.
//!
//! # It is not the default, deliberately
//!
//! It needs BTF, and a kernel without `CONFIG_DEBUG_INFO_BTF` has none — the
//! development host is one such machine. A backend that is unavailable on the
//! box its authors use is a backend nobody tests, so the tracefs reader stays
//! the default and this is chosen explicitly.
//!
//! # The one thing it adds, and the one thing it must not fake
//!
//! A record arrives with [`FLAG_HAS_TUPLE`](sipnab_bpf_types::FLAG_HAS_TUPLE)
//! set or clear. Set, the addresses
//! were read out of the socket the plaintext actually went out on, and the
//! packet carries them. Clear, the pairing did not hold — a write the library
//! buffered rather than sent — and the packet is built exactly as the tracefs
//! backend builds one: no addresses, port zero, the process named instead.
//! Filling in a plausible peer for the second case would make the first case
//! worthless, because nothing downstream could tell them apart.

use std::io;

use aya::maps::perf::{PerfEvent, PerfEventArrayBuffer};
use aya::maps::{Array, PerfEventArray};
use aya::programs::uprobe::UProbeScope;
use aya::programs::{KProbe, UProbe};
use aya::{Ebpf, EbpfLoader};
use sipnab_bpf_types::{SockOffsets, TlsRecord};

use super::bpf_record::{
    RingEvent, attach_failed, describe_targets, refuse_without_programs, take_event,
};
use super::bpf_rings::{RING_PAGES, open_rings};
use super::btf::Btf;
use super::reader::{Target, none_attached};
use crate::capture::channel::PacketTx;

/// The compiled kernel programs.
///
/// Built from `bpf/` by [`build.rs`](https://github.com/NormB/sipnab/blob/main/build.rs)
/// when the `bpf` feature is on, which is the only configuration that compiles
/// this module.
///
/// **`include_bytes!` yields alignment 1**, and the ELF parser underneath `aya`
/// reads the header by casting it out of the buffer rather than copying it, so
/// it refuses a byte-aligned buffer. The refusal is `error parsing ELF data`,
/// which reads as a corrupt object and sends you looking at the build.
/// Measured: the same bytes load from an aligned buffer and fail from one
/// offset by a single byte. `aya`'s include gives them eight.
const PROGRAM: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sipnab-bpf"));

/// Attach the TLS write program to one library.
///
/// A discovered library is read and checked by sipnab first, and attached
/// through the descriptor it was read from (see
/// [`super::library`]). One the operator named goes to `aya`, which also finds
/// a symbol that only the full symbol table or separate debug information has.
fn attach_target(prog: &mut UProbe, target: &Target) -> io::Result<()> {
    let failed = |e: &dyn std::fmt::Display| {
        io::Error::other(format!(
            "attaching {}:{} failed: {e}",
            target.library.display(),
            target.symbol
        ))
    };
    let scope = UProbeScope::AllProcesses;
    if target.discovered.is_none() {
        return prog
            .attach([target.symbol.as_str()], &target.library, scope)
            .map(|_link| ())
            .map_err(|e| failed(&e));
    }
    let found = super::library::locate(&target.library, &target.symbol, target.discovered)
        .map_err(|e| failed(&e))?;
    prog.attach([found.offset], &found.path, scope)
        .map(|_link| ())
        .map_err(|e| failed(&e))
}

/// A loaded, attached BPF capture.
///
/// Holds the loaded object because dropping it detaches every program and
/// frees every map — the same reason the tracefs reader owns its probe guard,
/// with the difference that the kernel cleans up after this one automatically.
pub struct BpfReader {
    /// The loaded object. Dropping it detaches everything.
    _bpf: Ebpf,
    /// Per-CPU ring buffers, already opened.
    ///
    /// The **synchronous** reader, not `aya`'s async one. sipnab's capture
    /// sources are plain OS threads that own their loop; wrapping this one in
    /// a runtime would put a scheduler between the kernel ring and the channel
    /// for no benefit, and would drag `tokio` into a feature that otherwise
    /// needs none.
    buffers: Vec<PerfEventArrayBuffer>,
    /// Reassembly buffer for the rare sample that wraps the ring boundary.
    ///
    /// The kernel writes a sample as one contiguous run only when it fits
    /// before the end of the mapping; otherwise it splits, and the reader is
    /// handed two slices. Reused across reads so the common (unsplit) case
    /// never allocates.
    stitch: Vec<u8>,
    /// Records the kernel dropped because this reader fell behind.
    lost: u64,
}

impl BpfReader {
    /// Load the programs, hand them the kernel's own struct offsets, and
    /// attach one uprobe per target plus the `tcp_sendmsg` kprobe.
    ///
    /// # Errors
    ///
    /// Every failure is reported rather than downgraded, because a capture that
    /// silently attached to nothing reads exactly like quiet traffic. A kernel
    /// with no BTF fails here by design: this backend has nothing to offer over
    /// the tracefs one without it, so falling back silently would leave an
    /// operator believing they had addresses they do not have.
    pub fn attach(targets: &[Target]) -> io::Result<Self> {
        Self::attach_program(PROGRAM, targets)
    }

    /// [`Self::attach`], with the compiled object as an argument.
    ///
    /// Separate so the refusal below is testable on EVERY build: a test that
    /// called `attach` on a build carrying the programs would try to load them.
    fn attach_program(program: &[u8], targets: &[Target]) -> io::Result<Self> {
        refuse_without_programs(program)?;

        let offsets = Btf::from_sys_fs()
            .and_then(|btf| btf.sock_offsets())
            .map_err(|e| {
                io::Error::other(format!(
                    "the BPF backend needs this kernel's BTF to locate the socket \
                     addresses, and could not read it: {e}. The tracefs backend \
                     works without BTF but cannot report addresses"
                ))
            })?;

        let mut bpf = EbpfLoader::new()
            .load(program)
            .map_err(|e| io::Error::other(format!("loading the BPF programs failed: {e}")))?;

        // Written BEFORE either program attaches. The program refuses to read a
        // socket while `valid` is zero, so there is no window in which it could
        // read at offset zero and report the result as an address.
        {
            let mut map: Array<_, SockOffsets> = Array::try_from(
                bpf.map_mut("OFFSETS")
                    .ok_or_else(|| io::Error::other("the object has no OFFSETS map"))?,
            )
            .map_err(|e| io::Error::other(format!("OFFSETS is not an array: {e}")))?;
            map.set(0, &offsets, 0)
                .map_err(|e| io::Error::other(format!("could not publish offsets: {e}")))?;
        }

        // The socket half first: a uprobe that fired before the kprobe existed
        // would park plaintext nothing would ever claim.
        {
            let prog: &mut KProbe = bpf
                .program_mut("sipnab_tcp_sendmsg")
                .ok_or_else(|| io::Error::other("the object has no tcp_sendmsg program"))?
                .try_into()
                .map_err(|e| io::Error::other(format!("not a kprobe: {e}")))?;
            prog.load()
                .map_err(|e| io::Error::other(format!("verifier rejected the kprobe: {e}")))?;
            prog.attach("tcp_sendmsg", 0)
                .map_err(|e| io::Error::other(format!("attaching tcp_sendmsg failed: {e}")))?;
        }

        {
            let prog: &mut UProbe = bpf
                .program_mut("sipnab_tls_write")
                .ok_or_else(|| io::Error::other("the object has no TLS write program"))?
                .try_into()
                .map_err(|e| io::Error::other(format!("not a uprobe: {e}")))?;
            prog.load()
                .map_err(|e| io::Error::other(format!("verifier rejected the uprobe: {e}")))?;
            let mut reasons = Vec::new();
            for t in targets {
                match attach_target(prog, t) {
                    Ok(()) => {}
                    Err(e) => reasons.push(t.left_out(e)?),
                }
            }
            if reasons.len() == targets.len() {
                return Err(none_attached(reasons));
            }
        }

        // Borrowed from the loaded object, not taken out of it. A ring does not
        // keep the map alive (in `aya` 0.14 it held a reference to it; from
        // 0.15 it does not), and the kernel empties a perf event array when
        // the last user-space descriptor of the map closes. Left inside `bpf`,
        // which `Self` keeps, the map lives exactly as long as the rings.
        let buffers = {
            let mut events = PerfEventArray::try_from(
                bpf.map_mut("EVENTS")
                    .ok_or_else(|| io::Error::other("the object has no EVENTS map"))?,
            )
            .map_err(|e| io::Error::other(format!("EVENTS is not a perf array: {e}")))?;
            let cpus =
                aya::util::online_cpus().map_err(|(_, e)| io::Error::other(e.to_string()))?;
            open_rings(
                cpus,
                |cpu| PerfEventArrayBuffer::open(cpu, RING_PAGES).map_err(io::Error::other),
                |cpu, ring| events.set(cpu, ring).map_err(io::Error::other),
            )?
        };

        Ok(Self {
            _bpf: bpf,
            buffers,
            stitch: Vec::with_capacity(size_of::<TlsRecord>()),
            lost: 0,
        })
    }

    /// Records the kernel dropped because this reader fell behind.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Drain every ring once, sending what arrives. Returns packets sent.
    pub fn drain_once(&mut self, tx: &PacketTx, ordinal: &mut u64) -> usize {
        let mut sent = 0;
        let mut lost = 0;
        let stitch = &mut self.stitch;
        for buf in &mut self.buffers {
            // Nothing queued on this CPU is the common case: these probes fire
            // per write, and a quiet trunk writes rarely.
            if !buf.readable() {
                continue;
            }
            buf.for_each(|event| {
                let event = match event {
                    PerfEvent::Lost { count } => RingEvent::Lost(count),
                    PerfEvent::Sample { head, tail } => RingEvent::Sample { head, tail },
                };
                let (s, l) = take_event(event, stitch, ordinal, tx);
                sent += s;
                lost += l;
            });
        }
        self.lost += lost;
        sent
    }
}

/// Run the BPF capture source to completion.
///
/// Mirrors the contract every other capture function follows: attach, signal
/// readiness once actually attached, then loop until shutdown.
///
/// **Readiness is signaled after the programs are attached, not before.** The
/// launch sequence waits on that signal before dropping privileges, and loading
/// BPF needs them.
///
/// # Errors
///
/// Propagates an attach failure after reporting it on `ready_tx`, so the caller
/// exits with a named reason rather than capturing nothing in silence.
pub fn capture_bpf(
    targets: &[crate::capture::UprobeTarget],
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
) -> anyhow::Result<()> {
    capture_bpf_with(PROGRAM, targets, tx, ready_tx)
}

/// [`capture_bpf`], with the compiled object as an argument -- for the same
/// reason as [`BpfReader::attach_program`].
fn capture_bpf_with(
    program: &[u8],
    targets: &[crate::capture::UprobeTarget],
    tx: PacketTx,
    ready_tx: Option<crossbeam_channel::Sender<Result<(), String>>>,
) -> anyhow::Result<()> {
    let attach: Vec<Target> = targets
        .iter()
        .map(|t| Target {
            library: std::path::PathBuf::from(&t.library),
            symbol: t.symbol.clone(),
            discovered: t.discovered,
        })
        .collect();
    let described = describe_targets(targets);

    let mut reader = match BpfReader::attach_program(program, &attach) {
        Ok(r) => r,
        Err(e) => return Err(attach_failed(&described, &e, ready_tx)),
    };
    tracing::info!(
        "BPF capture attached to {} librar{} [{described}] plus tcp_sendmsg. \
         Dialogs carry real addresses when a write and its send paired on one \
         thread, and none at all when they did not.",
        attach.len(),
        if attach.len() == 1 { "y" } else { "ies" }
    );
    if let Some(tx) = ready_tx {
        let _ = tx.send(Ok(()));
    }

    let mut ordinal = 0u64;
    while !crate::signals::shutdown_requested() {
        if reader.drain_once(&tx, &mut ordinal) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    let lost = reader.lost();
    if lost > 0 {
        tracing::warn!(
            "BPF capture: the kernel dropped {lost} record(s) because this reader \
             fell behind; those messages are missing from the capture"
        );
    }
    Ok(())
}
