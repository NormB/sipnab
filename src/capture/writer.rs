// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Pcap output writer with rotation support.
//!
//! [`PcapWriter`] writes classic pcap directly (buffered) or PCAP-NG via
//! - Writing captured packets to pcap files (standard pcap or PCAP-NG)
//! - File rotation by size (`--split filesize:N`)
//! - File rotation by duration (`--split duration:N`)
//! - On-demand rotation via SIGUSR1 (checked via [`crate::signals::rotation_requested`])
//! - Export mode control via `--pcap-export-mode` for TLS traffic

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use pcap_file::DataLink;
use pcap_file::Endianness;
use pcap_file::pcapng::PcapNgWriter as PcapFileNgWriter;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::blocks::opt_common::CommonOption;
use pcap_file::pcapng::blocks::section_header::{SectionHeaderBlock, SectionHeaderOption};

use super::packet::Packet;
use crate::annotate::pcapng::EpbComment;
use crate::signals;

/// Controls how encrypted traffic is written to output pcap files.
///
/// - `Decrypted`: What sipnab decrypted, written as plaintext frames (see
///   [`crate::capture::decrypted_export`], which the caller feeds; the writer
///   only writes what it is given). It never authorizes embedding TLS secrets.
/// - `EncryptedWithDsb`: Write original (encrypted) frames and include DSBs
///   containing the TLS key material so Wireshark can decrypt on load.
/// - `Raw`: Write original (encrypted) frames with no DSBs. The output file
///   contains only the packets as captured on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PcapExportMode {
    /// Plaintext export: SIP from TLS/WSS and RTP from SRTP, rebuilt; no keys.
    Decrypted,
    /// Write encrypted frames + DSBs for Wireshark decryption.
    EncryptedWithDsb,
    /// Write original frames only, no key material embedded.
    Raw,
}

impl PcapExportMode {
    /// Every mode, in the order `--help` lists them. The one list of the
    /// `--pcap-export-mode` vocabulary: the flag's accepted values, the
    /// parser and the `-O` log line all read it.
    pub const ALL: [Self; 3] = [Self::Decrypted, Self::EncryptedWithDsb, Self::Raw];

    /// The name `--pcap-export-mode` takes for this mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Decrypted => "decrypted",
            Self::EncryptedWithDsb => "encrypted+dsb",
            Self::Raw => "raw",
        }
    }

    /// The mode a `--pcap-export-mode` name names, or `None` for any other
    /// string.
    #[must_use]
    pub fn parse_mode(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.name() == s)
    }

    /// Whether this mode should include DSB blocks in the output.
    pub fn include_dsb(self) -> bool {
        matches!(self, Self::EncryptedWithDsb)
    }
}

/// Internal writer backend: either standard pcap or PCAP-NG.
enum WriterBackend {
    /// Standard pcap via the hand-rolled buffered writer.
    Pcap(RawPcapWriter),
    /// PCAP-NG via the `pcap-file` crate.
    PcapNg(PcapFileNgWriter<RecordFile>),
}

impl WriterBackend {
    /// The buffered file under either format.
    fn file(&mut self) -> &mut RecordFile {
        match self {
            Self::Pcap(w) => &mut w.out,
            Self::PcapNg(w) => w.get_mut(),
        }
    }
}

/// How much a [`RecordFile`] gathers before it writes: large enough that an
/// offline re-emit spills to the kernel thousands of packets at a time.
const RECORD_BUF_BYTES: usize = 256 * 1024;

/// How long a packet may wait in the buffer while more keep coming. When none
/// come it is written as soon as the receive loop finds its queue empty, or
/// after one empty wait of that loop, which is as long as this.
///
/// A tenth of a second is below what somebody following the file notices, and
/// at most ten extra `write(2)` calls a second, whatever the packet rate.
const FLUSH_INTERVAL: Duration = Duration::from_millis(100);

/// How many packets a busy writer takes between two looks at the clock. A
/// clock read per packet is a measurable share of a file run.
const CLOCK_EVERY: u64 = 256;

/// A capture file written in whole records.
///
/// What a caller writes gathers in memory, and only [`flush_records`] moves it
/// to the file, all of it, so between two flushes the file ends where a record
/// ends. `BufWriter` spills whenever it is full, in the middle of a record as
/// soon as not, and left that half record at the end of the file until the
/// next spill, for whoever was reading along.
///
/// [`flush_records`]: Self::flush_records
struct RecordFile {
    /// The destination.
    file: std::fs::File,
    /// Whole records not yet in the file.
    buf: Vec<u8>,
    /// Packets among them.
    packets: u64,
    /// Bytes in the file: the end of its last whole record.
    on_disk: u64,
}

impl RecordFile {
    /// Gather records for `file`, which is empty.
    fn new(file: std::fs::File) -> Self {
        Self {
            file,
            buf: Vec::new(),
            packets: 0,
            on_disk: 0,
        }
    }

    /// Write everything gathered to the file.
    ///
    /// # Errors
    ///
    /// The write's own error. The records stay gathered, so a later flush can
    /// still write them, and what the failed one put in the file is taken out
    /// again, so the file still ends at a whole record. A pipe or a device
    /// cannot take bytes back: there only the rest stays owed.
    fn flush_records(&mut self) -> std::io::Result<()> {
        use std::io::Write;
        let mut sent = 0;
        while sent < self.buf.len() {
            let failed = match self.file.write(&self.buf[sent..]) {
                Ok(0) => std::io::ErrorKind::WriteZero.into(),
                Ok(n) => {
                    sent += n;
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => e,
            };
            if sent > 0 && self.take_back().is_err() {
                self.buf.drain(..sent);
                self.on_disk += sent as u64;
            }
            return Err(failed);
        }
        self.on_disk += sent as u64;
        self.buf.clear();
        self.packets = 0;
        Ok(())
    }

    /// Replace everything written so far with `bytes`, in the file and in the
    /// buffer.
    fn restart(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.on_disk = 0;
        self.take_back()?;
        self.buf.clear();
        self.packets = 0;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Cut the file back to its last whole record.
    fn take_back(&mut self) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom};
        self.file.set_len(self.on_disk)?;
        self.file.seek(SeekFrom::Start(self.on_disk))?;
        Ok(())
    }

    /// Flush when the buffer is full. Called before a record, never inside
    /// one, so a failure leaves that record out of the buffer.
    #[inline]
    fn make_room(&mut self) -> std::io::Result<()> {
        if self.buf.len() >= RECORD_BUF_BYTES {
            self.flush_records()
        } else {
            Ok(())
        }
    }
}

impl std::io::Write for RecordFile {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Does nothing: the format writers do not know where a flush is wanted.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for RecordFile {
    /// For a writer dropped without [`PcapWriter::finish`]. Nobody is left to
    /// tell about an error.
    fn drop(&mut self) {
        let _ = self.flush_records();
    }
}

/// Snap length recorded in the classic-pcap global header (matches the
/// pcapng backend's IDB snaplen).
const RAW_PCAP_SNAPLEN: u32 = 0xFFFF;

/// Hand-rolled buffered classic-pcap writer.
///
/// Replaces libpcap's `Savefile` on the plain-pcap output path: `Savefile`
/// costs an FFI call plus a locked stdio `fwrite` per packet and silently
/// discards write errors. Classic pcap is a 24-byte global header followed
/// by 16-byte little-endian record headers, so writing it directly into
/// a large buffer turns the per-packet cost into a bounds-checked
/// memcpy — and write failures surface as errors.
struct RawPcapWriter {
    /// Buffered handle to the destination capture file.
    out: RecordFile,
}

/// The classic pcap global header: little-endian, version 2.4, microsecond
/// timestamps, `link_type`.
fn global_header(link_type: i32) -> [u8; 24] {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    header[4..6].copy_from_slice(&2u16.to_le_bytes()); // version major
    header[6..8].copy_from_slice(&4u16.to_le_bytes()); // version minor
    // thiszone + sigfigs stay zero
    header[16..20].copy_from_slice(&RAW_PCAP_SNAPLEN.to_le_bytes());
    header[20..24].copy_from_slice(&(link_type as u32).to_le_bytes());
    header
}

impl RawPcapWriter {
    /// Create the file and write the canonical little-endian global header
    /// (magic `d4c3b2a1`, version 2.4, microsecond timestamps).
    fn create(path: &Path, link_type: i32, mode: crate::new_file::CreateMode) -> Result<Self> {
        use std::io::Write;
        // Classic pcap has no block for keys, so no export mode puts any here.
        let file = crate::new_file::open_for_write(path, mode, 0o666)
            .with_context(|| format!("Failed to create output file '{}'", path.display()))?;
        let mut out = RecordFile::new(file);
        out.write_all(&global_header(link_type))
            .with_context(|| format!("Failed to write pcap header to '{}'", path.display()))?;
        Ok(Self { out })
    }

    /// Append one record: 16-byte LE header (seconds, microseconds,
    /// captured length, original length) followed by the captured bytes.
    /// `incl_len` is always `data.len()` — the record must describe exactly
    /// the bytes that follow it.
    fn write_record(
        &mut self,
        ts_sec: i64,
        ts_usec: u32,
        origlen: usize,
        data: &[u8],
    ) -> Result<()> {
        use std::io::Write;
        self.out.make_room().context("pcap output write")?;
        let mut rec = [0u8; 16];
        // Classic pcap carries 32-bit timestamps; saturate rather than wrap
        // (matches the format's own 2038 horizon).
        let secs = u32::try_from(ts_sec).unwrap_or(if ts_sec < 0 { 0 } else { u32::MAX });
        rec[0..4].copy_from_slice(&secs.to_le_bytes());
        rec[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        let orig = u32::try_from(origlen.max(data.len())).unwrap_or(u32::MAX);
        rec[12..16].copy_from_slice(&orig.to_le_bytes());
        self.out
            .write_all(&rec)
            .context("pcap record header write")?;
        self.out.write_all(data).context("pcap record data write")?;
        Ok(())
    }
}

/// How a [`PcapWriter`] writes: when it rotates, in which format, and what
/// it says about itself.
#[derive(Debug, Clone)]
pub struct PcapWriterOptions<'a> {
    /// Rotate to a new file past this many bytes.
    pub max_file_bytes: Option<u64>,
    /// Rotate to a new file after this long.
    pub max_file_duration: Option<std::time::Duration>,
    /// pcapng rather than classic pcap.
    pub pcapng: bool,
    /// What goes into the file: decrypted, encrypted with keys, or raw.
    pub export_mode: PcapExportMode,
    /// The capture source, named in the pcapng Interface Description Block.
    pub interface: Option<&'a str>,
    /// A note for the pcapng section comment saying how the file was made.
    pub provenance: Option<String>,
    /// How the file is opened: replacing what is there (a path the operator
    /// chose) or creating only a new file (a path a remote caller named).
    /// Rotation opens each split file the same way.
    pub create: crate::new_file::CreateMode,
}

/// Pcap output writer with optional file rotation.
///
/// Wraps the raw classic-pcap writer or a PCAP-NG writer and tracks state for rotation decisions.
pub struct PcapWriter {
    /// The underlying writer backend.
    backend: WriterBackend,
    /// Base path for output files (used for rotation naming).
    base_path: PathBuf,
    /// Link-layer type (pcap integer value).
    link_type_raw: i32,
    /// Whether `link_type_raw` stands in for the one the first packet names:
    /// the file was opened before any packet came.
    link_type_to_follow: bool,
    /// Whether to use PCAP-NG format.
    use_pcapng: bool,
    /// Current file sequence number (0 for the first file).
    sequence: u32,
    /// Bytes written to the current file.
    bytes_written: u64,
    /// Bytes written to the files this writer opened and rotation closed,
    /// each counted as `bytes_written` counted it; see
    /// [`run_bytes_written`](Self::run_bytes_written).
    closed_files_bytes: u64,
    /// When the current file was opened.
    file_opened_at: Instant,
    /// Rotate when file exceeds this size in bytes (from `--split filesize:N`).
    max_file_bytes: Option<u64>,
    /// Rotate when file has been open for this duration (from `--split duration:N`).
    max_file_duration: Option<std::time::Duration>,
    /// Whether SIGUSR1 rotates this file; see
    /// [`rotate_on_signal`](Self::rotate_on_signal).
    on_signal: bool,
    /// Whether every packet is flushed as it is written; see
    /// [`packet_buffered`](Self::packet_buffered).
    packet_buffered: bool,
    /// When the buffer was last flushed; `None` before the first flush, which
    /// is due at once.
    flushed_at: Option<Instant>,
    /// Packets this writer was given.
    offered: u64,
    /// Packets it took into its buffer.
    taken: u64,
    /// Packets taken since the current file was opened.
    in_file: u64,
    /// How encrypted traffic should be exported (controls DSB inclusion).
    export_mode: PcapExportMode,
    /// Whether a DSB has already been written to the current file.
    dsb_written: bool,
    /// Frames written whose captured bytes were shorter than the wire length.
    ///
    /// An `-O` fed by a truncated capture produces an output that LOOKS whole:
    /// every frame is present, the count is right, and the bytes each frame
    /// carries stop early. Anything downstream — a codec analysis, a replay, a
    /// carrier handing it to their vendor — reads a complete file (#149).
    truncated_written: u64,
    /// Next `truncated_written` value at which to warn (1, then x10).
    ///
    /// Escalating rather than once-only or per-frame: a single line can scroll
    /// past on a long run, and one per frame would bury the capture's own
    /// output under millions of copies of the same fact.
    next_truncation_warn: u64,
    /// Provenance note embedded as the pcapng section comment, if any.
    ///
    /// Stored rather than passed once, because rotation writes a fresh SHB and
    /// a split file that lost the note would be the artifact most likely to
    /// travel alone. See [`PcapWriter::with_provenance`].
    provenance: Option<String>,
    /// How each file is opened, the first and every rotated one. See
    /// [`PcapWriterOptions::create`].
    create: crate::new_file::CreateMode,
    /// pcapng interface table: index = the `interface_id` stamped on EPBs.
    /// An entry is appended (with an IDB written just before the packet's
    /// own block) the first time a packet arrives from a not-yet-seen
    /// (source name, link type) pair. Carried across rotation so every split
    /// file re-emits the full set of IDBs.
    ///
    /// Starts EMPTY, even when the constructor was told a capture source:
    /// see [`default_source`](Self::default_source).
    interfaces: Vec<InterfaceEntry>,
    /// How many split files to keep, or `None` for "keep every one".
    ///
    /// `None` is the default and the only state that reaches a writer nobody
    /// configured. See [`keep_last_splits`](Self::keep_last_splits).
    keep_last: Option<u32>,
    /// Split files THIS writer created, oldest first, capped at `keep_last`.
    ///
    /// The deletion list. It is populated only while a bound is set, so a
    /// writer with no bound has nothing it could delete even if the eviction
    /// were called, and a long unbounded run does not accumulate a path per
    /// rotation for no reason.
    created: std::collections::VecDeque<PathBuf>,
    /// Split files this writer deleted to stay inside `keep_last`.
    splits_deleted: u64,
    /// The capture source the constructor was told about (`--interface`, or
    /// the `-I` argument), used to name the FIRST interface when the first
    /// packet carries no source of its own.
    ///
    /// It is only a fallback because the constructor's idea of the source can
    /// be coarser than the packets': `-I /captures` names a directory, and no
    /// frame was ever captured from a directory. Writing its IDB eagerly made
    /// that guess interface 0 of every export — either a phantom interface
    /// with no packets on it, or (when the guess happened to be one member of
    /// a multi-file set) the name every frame of every OTHER member was
    /// attributed to. Deferring it lets the first packet's own source win.
    default_source: Option<String>,
}

/// One entry of the writer's pcapng interface table (index = interface_id):
/// the source name recorded as the IDB `if_name` option (`None` when the
/// source had no identity to record) and the link type its IDB declares. Devices
/// can report different link types (e.g. `eth0` = Ethernet, `any` = Linux
/// SLL), and so can the members of a multi-file input set, so an entry is
/// identified by BOTH — one IDB declares exactly one link type.
struct InterfaceEntry {
    /// Interface name recorded in the IDB `if_name` option, if known.
    name: Option<String>,
    /// Pcap link-layer type declared by this interface's IDB.
    link_type: i32,
}

impl PcapWriter {
    /// Create a new pcap writer at the given path.
    ///
    /// The file is created immediately with the specified link-layer type.
    /// Rotation parameters are optional; pass `None` to disable automatic rotation.
    /// Uses standard pcap format and `Raw` export mode.
    ///
    /// Warns if the path contains `..` components, which may indicate path
    /// traversal. The file is still opened (user may have legitimate reasons).
    pub fn new(
        path: &Path,
        link_type: i32,
        max_file_bytes: Option<u64>,
        max_file_duration: Option<std::time::Duration>,
    ) -> Result<Self> {
        Self::with_format(
            path,
            link_type,
            max_file_bytes,
            max_file_duration,
            false,
            PcapExportMode::Raw,
        )
    }

    /// Create a new writer with explicit format and export mode selection.
    ///
    /// When `pcapng` is `true`, the output uses PCAP-NG format; otherwise
    /// standard pcap. The `export_mode` controls whether DSB blocks are
    /// written for TLS key material. The capture interface is left unrecorded;
    /// use [`with_interface`](Self::with_interface) to embed it.
    pub fn with_format(
        path: &Path,
        link_type: i32,
        max_file_bytes: Option<u64>,
        max_file_duration: Option<std::time::Duration>,
        pcapng: bool,
        export_mode: PcapExportMode,
    ) -> Result<Self> {
        Self::with_interface(
            path,
            link_type,
            max_file_bytes,
            max_file_duration,
            pcapng,
            export_mode,
            None,
        )
    }

    /// As [`with_format`](Self::with_format), but records the capture
    /// `interface` name in the pcapng Interface Description Block so the export
    /// is self-describing (SNB-0001). Pass the capture device for live capture
    /// or the input source for replay; `None` (or empty) records no name.
    pub fn with_interface(
        path: &Path,
        link_type: i32,
        max_file_bytes: Option<u64>,
        max_file_duration: Option<std::time::Duration>,
        pcapng: bool,
        export_mode: PcapExportMode,
        interface: Option<&str>,
    ) -> Result<Self> {
        Self::with_provenance(
            path,
            link_type,
            PcapWriterOptions {
                max_file_bytes,
                max_file_duration,
                pcapng,
                export_mode,
                interface,
                provenance: None,
                create: crate::new_file::CreateMode::Replace,
            },
        )
    }

    /// As [`with_interface`](Self::with_interface), plus a provenance note
    /// written into the pcapng section comment.
    ///
    /// # Why an export needs one
    ///
    /// A pcap that leaves sipnab is the thing that gets forwarded — to a
    /// carrier, into a ticket, at a regulator. The person who opens it never
    /// saw the MCP tool description and never read the docs, so anything the
    /// file does not say about itself is something they will assume. The most
    /// important thing to say is when the frames were REBUILT rather than
    /// copied: `export_capture` synthesizes an Ethernet/IP/UDP frame around
    /// each held SIP message, which is faithful at the SIP layer and invented
    /// below it. #103 fixed the tool description, which reaches the agent; this
    /// reaches the engineer holding the file.
    ///
    /// `capinfos` prints the comment and Wireshark shows it under
    /// Statistics > Capture File Properties, so it is visible without knowing
    /// to look for it.
    ///
    /// Classic pcap has nowhere to put this — the format has no comment field —
    /// so a note passed with `pcapng: false` is silently unrepresentable. Pass
    /// `pcapng: true` for anything that will travel.
    pub fn with_provenance(
        path: &Path,
        link_type: i32,
        options: PcapWriterOptions<'_>,
    ) -> Result<Self> {
        let PcapWriterOptions {
            max_file_bytes,
            max_file_duration,
            pcapng,
            export_mode,
            interface,
            provenance,
            create,
        } = options;
        // M5: Warn on path traversal components
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            tracing::warn!(
                "Output path '{}' contains '..' components — verify this is intentional",
                path.display()
            );
        }

        // No IDB yet: the first packet decides what interface 0 is called,
        // falling back to `default_source` only if it carries no source of
        // its own. See the field's documentation.
        let interfaces: Vec<InterfaceEntry> = Vec::new();
        let default_source = interface.filter(|n| !n.is_empty()).map(str::to_string);

        // Classic pcap keeps header bytes out of the `--split` accounting
        // (its 24-byte global header has always been uncounted); pcapng
        // counts the SHB + IDB header bytes so rotation fires at the real
        // file size.
        let (backend, header_bytes) = if pcapng {
            create_pcapng_backend(
                path,
                &interfaces,
                provenance.as_deref(),
                create,
                export_mode,
            )?
        } else {
            (
                WriterBackend::Pcap(RawPcapWriter::create(path, link_type, create)?),
                0,
            )
        };

        tracing::info!(
            "Writing packets to '{}' ({}, mode={})",
            path.display(),
            if pcapng { "pcapng" } else { "pcap" },
            export_mode.name(),
        );

        Ok(Self {
            backend,
            base_path: path.to_path_buf(),
            link_type_raw: link_type,
            link_type_to_follow: false,
            use_pcapng: pcapng,
            sequence: 0,
            bytes_written: header_bytes,
            closed_files_bytes: 0,
            file_opened_at: Instant::now(),
            max_file_bytes,
            max_file_duration,
            on_signal: false,
            packet_buffered: false,
            flushed_at: None,
            offered: 0,
            taken: 0,
            in_file: 0,
            export_mode,
            dsb_written: false,
            provenance,
            create,
            truncated_written: 0,
            next_truncation_warn: 1,
            interfaces,
            keep_last: None,
            created: std::collections::VecDeque::new(),
            splits_deleted: 0,
            default_source,
        })
    }

    /// Keep only the newest `keep` split files, DELETING the rest as rotation
    /// creates them.
    ///
    /// Off unless a caller asks for it: a writer nobody configured keeps every
    /// file it writes, because a capture is very often the only copy of the
    /// evidence that will ever exist, and no output is worth the input it
    /// destroys (the reasoning of [`crate::capture::output_guard`], applied to
    /// this run's own files).
    ///
    /// # Arguments
    ///
    /// * `keep` — how many files to keep, counting the one being written.
    ///   `None` keeps every file. `Some(0)` also keeps every file: zero names
    ///   the open file among the things it would remove, so it turns the bound
    ///   off rather than emptying the directory — the reading the sibling
    ///   capacity flags already use.
    ///
    /// # What is eligible for deletion
    ///
    /// Only files THIS writer created and named, remembered as it creates
    /// them: the path given to the constructor and every rotation after it.
    /// The directory is never enumerated and no pattern is ever matched
    /// against it, so a file another sipnab, another tool, or the operator put
    /// there is not deletable however exactly its name resembles a rotation.
    ///
    /// # After a crash
    ///
    /// The list lives in memory. A run killed by SIGKILL (or a power loss)
    /// leaves behind every file it had not yet deleted, and the next run
    /// starts with an empty list — it cannot adopt those files, so it will
    /// never delete them. Clearing them is the operator's, deliberately: a
    /// tool that deleted capture files it did not create would be a worse
    /// failure than the disk space it recovered.
    ///
    /// Note that a re-run against the same `-O` path reuses the same
    /// sequence numbers and OVERWRITES what it collides with, exactly as it
    /// did before this bound existed.
    #[must_use]
    pub fn keep_last_splits(mut self, keep: Option<u32>) -> Self {
        self.keep_last = keep.filter(|&n| n > 0);
        self.created.clear();
        if self.keep_last.is_some() {
            self.created.push_back(self.current_path());
        }
        self
    }

    /// Rotate this file on SIGUSR1. For the `-O` output alone: the signal is
    /// one request, and an export written meanwhile must not take it.
    #[must_use]
    pub fn rotate_on_signal(mut self) -> Self {
        self.on_signal = true;
        self
    }

    /// Take the link type from the first packet, for a file opened before one
    /// came; and put the header in the file now.
    ///
    /// A live run's output exists from the start, so what waits for the file
    /// finds it, a rotation has something to rotate, and a link that stays
    /// silent leaves a valid file with no packets.
    ///
    /// # Errors
    ///
    /// The header could not be written.
    pub fn before_the_first_packet(mut self) -> Result<Self> {
        self.link_type_to_follow = true;
        self.flush_at(Instant::now())?;
        Ok(self)
    }

    /// Declare `link_type` in the open file when it is the first packet's and
    /// the file named another in its place. No packet is in the file yet, so
    /// the header is all there is to change; pcapng states a link type with
    /// each interface, and that is written later.
    fn adopt_link_type(&mut self, link_type: i32) -> Result<()> {
        if !std::mem::take(&mut self.link_type_to_follow) || link_type == self.link_type_raw {
            return Ok(());
        }
        self.link_type_raw = link_type;
        if let WriterBackend::Pcap(w) = &mut self.backend {
            w.out
                .restart(&global_header(link_type))
                .context("pcap header write")?;
        }
        Ok(())
    }

    /// Write each packet to the file as it arrives (`--packet-buffered`)
    /// instead of within a tenth of a second.
    #[must_use]
    pub fn packet_buffered(mut self, on: bool) -> Self {
        self.packet_buffered = on;
        self
    }

    /// Packets written to the output, those still in the buffer excluded.
    #[must_use]
    pub fn packets_written(&mut self) -> u64 {
        self.taken - self.backend.file().packets
    }

    /// Packets this writer was given that are not in the output: a write that
    /// failed, and what a failed flush left in the buffer. Final after
    /// [`finish`](Self::finish).
    #[must_use]
    pub fn packets_lost(&mut self) -> u64 {
        self.offered - self.packets_written()
    }

    /// Flush what the buffer holds unless a flush was less than
    /// a tenth of a second ago. The receive loop calls it whenever its queue
    /// is empty.
    ///
    /// # Errors
    ///
    /// The write failed; the packets stay in the buffer.
    pub fn flush_when_due(&mut self) -> Result<()> {
        if self.backend.file().buf.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        if self
            .flushed_at
            .is_some_and(|at| now.duration_since(at) < FLUSH_INTERVAL)
        {
            return Ok(());
        }
        self.flush_at(now)
    }

    /// What an idle link owes the output: a rotation that is due, by SIGUSR1
    /// or `--split duration:N`, and the packets still in the buffer. The
    /// receive loop calls it each time it waited and nothing came.
    ///
    /// # Errors
    ///
    /// The write failed, or the next file could not be created.
    pub fn on_quiet_link(&mut self) -> Result<()> {
        if self.should_rotate() {
            self.rotate()?;
        }
        if self.backend.file().buf.is_empty() {
            return Ok(());
        }
        self.flush_at(Instant::now())
    }

    /// Flush the buffer at `now`.
    fn flush_at(&mut self, now: Instant) -> Result<()> {
        self.backend
            .file()
            .flush_records()
            .context("writing buffered packets")?;
        self.flushed_at = Some(now);
        Ok(())
    }

    /// The file this writer has open: the constructor's path until the first
    /// rotation, and the sequenced name after each one.
    fn current_path(&self) -> PathBuf {
        if self.sequence == 0 {
            self.base_path.clone()
        } else {
            rotated_path(&self.base_path, self.sequence)
        }
    }

    /// How many split files this writer deleted to stay inside the bound.
    ///
    /// Zero whenever no bound was set, which is what an operator who never
    /// asked for a ring buffer must be able to rely on.
    pub fn splits_deleted(&self) -> u64 {
        self.splits_deleted
    }

    /// Write a packet to the output file.
    ///
    /// Checks rotation conditions (size, duration, SIGUSR1) before writing.
    /// If rotation is needed, the current file is closed and a new one opened
    /// with an incremented sequence number.
    ///
    /// # Arguments
    ///
    /// * `packet` - the captured packet; its timestamp, captured bytes, and
    ///   original length become the pcap record / EPB.
    ///
    /// # Errors
    ///
    /// Fails when rotation cannot open the new file, the backend write fails
    /// (e.g. disk full), or — on the classic-pcap backend only — the packet's
    /// link type is not the one the file's global header declares. Classic
    /// pcap has a single link type per file, so such a frame cannot be
    /// recorded truthfully; the error names both link types and `--pcapng`,
    /// which can carry them together.
    ///
    /// # Side effects
    ///
    /// Appends to the (buffered) output file, may rotate to a new file, and
    /// advances the `bytes_written` counter by the on-disk record size
    /// (framing + payload, so `--split filesize:N` rotates at the real file
    /// size). On the pcapng backend, the first packet from a not-yet-seen
    /// (interface, link type) pair also appends that interface's IDB (and
    /// counts its bytes) before the packet's EPB.
    pub fn write(&mut self, packet: &Packet) -> Result<()> {
        self.write_annotated(packet, &[])
    }

    /// Write a packet with operator notes as its pcapng packet comments.
    ///
    /// Each [`EpbComment`] becomes one `opt_comment` on the packet's Enhanced
    /// Packet Block (draft-ietf-opsawg-pcapng section 3.5, which lets the
    /// option repeat), in the order given. With no comments this is exactly
    /// [`write`](Self::write), byte for byte.
    ///
    /// The comments can only come from [`crate::annotate`]: this is the one
    /// place a note's text enters a capture file, and an exporter that does
    /// not import that module has no way to make one.
    ///
    /// # Errors
    ///
    /// Everything [`write`](Self::write) fails on, and — on the classic-pcap
    /// backend — any comment at all. Classic pcap has no field for one, and a
    /// frame written without the note it was given would hand the operator a
    /// file that looks annotated and is not, so the frame is refused whole and
    /// nothing is written for it.
    pub fn write_annotated(&mut self, packet: &Packet, comments: &[EpbComment]) -> Result<()> {
        if !comments.is_empty() && !self.use_pcapng {
            anyhow::bail!(
                "'{}' is classic pcap, which has no field for a packet comment, so \
                 the {} note(s) on this frame cannot be written. Write .pcapng.",
                self.base_path.display(),
                comments.len(),
            );
        }
        self.offered += 1;
        self.adopt_link_type(packet.link_type)?;
        // A frame the kernel truncated at snaplen goes into the output at its
        // captured length, and nothing in the file says the rest existed. The
        // count is right, every frame is there, and each one stops early —
        // which is the shape of every other defect this tree has closed (#149).
        if packet.caplen < packet.origlen {
            self.truncated_written += 1;
            if self.truncated_written >= self.next_truncation_warn {
                tracing::warn!(
                    "Output is TRUNCATED: {} frame(s) written with fewer bytes \
                     than they carried on the wire (this one {} of {}). The file \
                     will look complete — same frame count, short payloads. \
                     Raise --snaplen to capture whole frames.",
                    self.truncated_written,
                    packet.caplen,
                    packet.origlen,
                );
                self.next_truncation_warn = self.next_truncation_warn.saturating_mul(10);
            }
        }

        // Check if rotation is needed before writing
        if self.should_rotate() {
            self.rotate()?;
        }
        // `--split duration:N` counts from a file's first packet: a file that
        // waited empty through a silence is not due the moment one arrives.
        if self.in_file == 0 && self.max_file_duration.is_some() {
            self.file_opened_at = Instant::now();
        }
        // A queue that never empties never calls `flush_when_due`.
        if self.in_file.is_multiple_of(CLOCK_EVERY) && self.in_file > 0 {
            self.flush_when_due()?;
        }

        match &mut self.backend {
            WriterBackend::Pcap(w) => {
                // A classic pcap file states ONE link type, in its global
                // header, and every reader decodes every record with it.
                // A packet captured on a different link layer cannot be
                // written here truthfully: it would arrive at a carrier, a
                // regulator or a court as bytes that decode cleanly into
                // packets nobody sent. Refuse. `--pcapng` carries the same
                // set faithfully, one interface per link type, so the
                // remedy is named in the error rather than left to be
                // guessed.
                if packet.link_type != self.link_type_raw {
                    anyhow::bail!(
                        "link type mismatch: this frame is {}, but '{}' declares {} in its \
                         header. Classic pcap records one link-layer type for the whole \
                         file, so writing it would present these frames as {}. Re-run with \
                         --pcapng, which records a link type per interface.",
                        describe_link_type(packet.link_type),
                        self.base_path.display(),
                        describe_link_type(self.link_type_raw),
                        describe_link_type(self.link_type_raw),
                    );
                }
                let ts = packet.timestamp;
                w.write_record(
                    ts.timestamp(),
                    ts.timestamp_subsec_micros(),
                    packet.origlen,
                    &packet.data,
                )?;
                // Classic pcap: 16-byte record header + captured bytes.
                self.bytes_written += 16 + packet.data.len() as u64;
            }
            WriterBackend::PcapNg(writer) => {
                writer
                    .get_mut()
                    .make_room()
                    .context("pcapng output write")?;
                // Resolve the packet to its pcapng interface_id, appending an
                // IDB the first time an unseen interface appears (the format
                // allows IDBs interleaved with packet blocks).
                //
                // Interface identity is (name, LINK TYPE), not name alone. An
                // IDB declares exactly one link type and every EPB is decoded
                // with its interface's, so a packet whose link layer differs
                // from an entry's needs an entry of its own — matching on the
                // name alone silently decoded it as the other link type.
                //
                // A packet's source is its OWN name when it has one — the
                // capture device for live, the capture FILE for replay. Two
                // inputs at the same link type are otherwise indistinguishable
                // here, and every frame of the second one was attributed to
                // the first: an export that names the wrong origin with no
                // hint that it is guessing.
                //
                // Packets with no source identity at all (synthetic) belong
                // to any entry whose link type agrees. The table stays tiny
                // (one entry per source/link-type pair), so a linear scan per
                // packet is cheap — the common single-source case matches
                // entry 0.
                let name = packet.interface.as_deref().filter(|n| !n.is_empty());
                let existing = self.interfaces.iter().position(|e| {
                    e.link_type == packet.link_type && (name.is_none() || e.name.as_deref() == name)
                });
                let interface_id = match existing {
                    Some(id) => id as u32,
                    None => {
                        // The constructor-supplied source names the FIRST
                        // interface only, and only when the packet brought no
                        // name of its own. A later entry exists because this
                        // packet's source or link type is genuinely different,
                        // so borrowing the constructor's name for it would
                        // assert an origin nothing established.
                        let idb_name = name.or_else(|| {
                            self.interfaces
                                .is_empty()
                                .then_some(self.default_source.as_deref())
                                .flatten()
                        });
                        let idb = build_idb(packet.link_type, idb_name);
                        let idb_bytes = writer
                            .write_pcapng_block(idb)
                            .map_err(|e| anyhow::anyhow!("PCAP-NG IDB write error: {e}"))?;
                        self.bytes_written += idb_bytes as u64;
                        self.interfaces.push(InterfaceEntry {
                            name: idb_name.map(str::to_string),
                            link_type: packet.link_type,
                        });
                        (self.interfaces.len() - 1) as u32
                    }
                };

                let ts = packet.timestamp;
                // PCAP-NG timestamps are in nanoseconds since epoch
                let nanos: u64 = ts
                    .timestamp_nanos_opt()
                    .and_then(|n| u64::try_from(n).ok())
                    .unwrap_or(0);
                let timestamp = Duration::from_nanos(nanos);

                let epb = EnhancedPacketBlock {
                    interface_id,
                    timestamp,
                    original_len: packet.origlen as u32,
                    data: Cow::Borrowed(&packet.data),
                    // Empty for every frame without a note, so an export that
                    // carries none is byte for byte what it always was.
                    options: comments.iter().map(EpbComment::option).collect(),
                };

                let epb_bytes = writer
                    .write_pcapng_block(epb)
                    .map_err(|e| anyhow::anyhow!("PCAP-NG write error: {e}"))?;
                self.bytes_written += epb_bytes as u64;
            }
        }
        self.backend.file().packets += 1;
        self.taken += 1;
        self.in_file += 1;

        if self.packet_buffered {
            self.flush_at(Instant::now())?;
        }
        Ok(())
    }

    /// How many frames went into the output with fewer bytes than they carried
    /// on the wire.
    ///
    /// Exposed so a caller can report the loss without parsing log lines, and
    /// so a test can assert the ACCOUNTING rather than the wording (#149).
    #[must_use]
    pub fn truncated_frames_written(&self) -> u64 {
        self.truncated_written
    }

    /// Write `packet` with `label`, a fixed sipnab-written text, as its
    /// PCAP-NG comment; on classic pcap, which has no comment field, write it
    /// bare. The decrypted export labels each frame it rebuilt this way.
    ///
    /// # Errors
    ///
    /// Everything [`write`](Self::write) fails on.
    pub fn write_labeled(&mut self, packet: &Packet, label: &'static str) -> Result<()> {
        if self.use_pcapng {
            self.write_annotated(packet, &[EpbComment::fixed_label(label)])
        } else {
            self.write(packet)
        }
    }

    /// The export mode this writer was opened with.
    pub fn export_mode(&self) -> PcapExportMode {
        self.export_mode
    }

    /// Write a Name Resolution Block (pcapng only) mapping IP addresses to
    /// host/FQDN names.
    ///
    /// `entries` are `(ip, names)` pairs (e.g. from
    /// [`crate::names::NameResolver::nrb_entries`]); names should already be
    /// validated. A no-op for empty input or the plain-pcap backend. An
    /// `opt_comment` records sipnab as the producer.
    pub fn write_name_resolution_block(
        &mut self,
        entries: &[(std::net::IpAddr, Vec<String>)],
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        match &mut self.backend {
            WriterBackend::PcapNg(writer) => {
                use pcap_file::pcapng::blocks::name_resolution::{
                    Ipv4Record, Ipv6Record, NameResolutionBlock, NameResolutionOption, Record,
                };
                let mut records: Vec<Record> = Vec::with_capacity(entries.len());
                for (ip, names) in entries {
                    let names: Vec<Cow<str>> =
                        names.iter().map(|n| Cow::Owned(n.clone())).collect();
                    match ip {
                        std::net::IpAddr::V4(v4) => records.push(Record::Ipv4(Ipv4Record {
                            ip_addr: *v4,
                            names,
                        })),
                        std::net::IpAddr::V6(v6) => records.push(Record::Ipv6(Ipv6Record {
                            ip_addr: *v6,
                            names,
                        })),
                    }
                }
                let block = NameResolutionBlock {
                    records,
                    options: vec![NameResolutionOption::Common(CommonOption::Comment(
                        Cow::Borrowed("name resolution added by sipnab"),
                    ))],
                };
                writer.get_mut().make_room().context("NRB write")?;
                let nrb_bytes = writer
                    .write_pcapng_block(block)
                    .map_err(|e| anyhow::anyhow!("NRB write error: {e}"))?;
                // Counted like every other block: `--split` and
                // `--autostop filesize:` read this counter.
                self.bytes_written += nrb_bytes as u64;
                Ok(())
            }
            WriterBackend::Pcap(_) => {
                tracing::warn!("Name Resolution Blocks require PCAP-NG format; skipping");
                Ok(())
            }
        }
    }

    /// Write a DSB from a keylog file, if the export mode requires it.
    ///
    /// Reads the SSLKEYLOGFILE at `keylog_path` and embeds its content as a
    /// Decryption Secrets Block. No-ops if:
    /// - The export mode is not `EncryptedWithDsb`
    /// - A DSB has already been written to the current file
    /// - The keylog file cannot be read (logs a warning)
    /// - The backend is standard pcap (DSBs require PCAP-NG)
    ///
    /// # Side effects
    ///
    /// Reads `keylog_path` from disk, appends a DSB to the output on success,
    /// sets the per-file `dsb_written` latch, and logs the outcome.
    pub fn maybe_write_keylog_dsb(&mut self, keylog_path: &Path) -> Result<()> {
        if !self.export_mode.include_dsb() {
            return Ok(());
        }
        if self.dsb_written {
            return Ok(());
        }
        match std::fs::read(keylog_path) {
            Ok(data) if !data.is_empty() => {
                self.write_dsb(&data)?;
                self.dsb_written = true;
                tracing::info!(
                    "Wrote DSB ({} bytes of key material) to '{}'",
                    data.len(),
                    self.base_path.display(),
                );
            }
            Ok(_) => {
                tracing::debug!(
                    "Keylog file '{}' is empty; skipping DSB",
                    keylog_path.display()
                );
            }
            Err(e) => {
                tracing::warn!(
                    "Cannot read keylog '{}' for DSB: {e}",
                    keylog_path.display()
                );
            }
        }
        Ok(())
    }

    /// Write a Decryption Secrets Block (DSB) containing TLS key material.
    ///
    /// The `secrets_data` should be SSLKEYLOGFILE-format content.
    /// Call after IDB, before first EPB. Only works with PCAP-NG backend;
    /// silently skips if using standard pcap format.
    ///
    /// Prefer [`maybe_write_keylog_dsb`](Self::maybe_write_keylog_dsb) which
    /// checks the export mode automatically.
    pub fn write_dsb(&mut self, secrets_data: &[u8]) -> Result<()> {
        match &mut self.backend {
            WriterBackend::PcapNg(writer) => {
                // DSB body: secrets_type (4 LE) + secrets_length (4 LE) + data + padding
                let mut body = Vec::with_capacity(8 + secrets_data.len());
                // TLS Key Log type = 0x544c534b ("TLSK")
                body.extend_from_slice(&0x544c534bu32.to_le_bytes());
                body.extend_from_slice(&(secrets_data.len() as u32).to_le_bytes());
                body.extend_from_slice(secrets_data);
                // Pad to 4-byte boundary
                let pad = (4 - (secrets_data.len() % 4)) % 4;
                body.resize(body.len() + pad, 0);

                use pcap_file::pcapng::blocks::unknown::UnknownBlock;
                let block = UnknownBlock {
                    type_: 0x0000000A, // DSB block type
                    length: (12 + body.len()) as u32,
                    value: Cow::Owned(body),
                };
                writer.get_mut().make_room().context("DSB write")?;
                let dsb_bytes = writer
                    .write_pcapng_block(block)
                    .map_err(|e| anyhow::anyhow!("DSB write error: {e}"))?;
                // Counted like every other block: `--split` and
                // `--autostop filesize:` read this counter.
                self.bytes_written += dsb_bytes as u64;
                Ok(())
            }
            WriterBackend::Pcap(_) => {
                tracing::warn!("DSB blocks require PCAP-NG format; skipping");
                Ok(())
            }
        }
    }

    /// Return the number of bytes written to the current output file.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Return the bytes this writer has written to every file it opened, the
    /// files rotation closed and `--split-keep` deleted included, counted as
    /// [`bytes_written`](Self::bytes_written) counts each one.
    ///
    /// `--autostop filesize` reads this. It read the per-file counter, which
    /// [`rotate`](Self::rotate) sets back to the new file's header size, so
    /// with a `--split` smaller than the limit the stop never came (FILE-1).
    pub fn run_bytes_written(&self) -> u64 {
        self.closed_files_bytes.saturating_add(self.bytes_written)
    }

    /// Flush buffered output to disk, surfacing any deferred write error.
    ///
    /// Both backends buffer whole records in memory, and the buffer's `Drop`
    /// flushes but silently DISCARDS errors — without an explicit
    /// `finish()` at end of capture, the tail of the file can be lost
    /// (ENOSPC, revoked permissions, dead NFS mount) with exit code 0
    /// and no operator signal. Call this when capture ends and report
    /// the error.
    pub fn finish(&mut self) -> Result<()> {
        // A capture that yielded no packets still has to say what it was a
        // capture OF. Interface 0's IDB is normally written by the first
        // packet (which knows its own source); with no packets at all, the
        // constructor's source is the only thing known, and a section with no
        // IDB would leave the export saying nothing about where it came from.
        self.ensure_pcapng_interface()?;
        // Said again at the end because the escalating warnings above are
        // spread across the run and the last one may be thousands of frames
        // old. The closing line is the one an operator reads (#149).
        if self.truncated_written > 0 {
            tracing::warn!(
                "Output is INCOMPLETE: {} frame(s) were written truncated. \
                 The file has the right frame count and short payloads, so \
                 nothing downstream can tell. Re-capture with a larger \
                 --snaplen if the full bytes matter.",
                self.truncated_written,
            );
        }
        let format = if self.use_pcapng { "pcapng" } else { "pcap" };
        self.backend
            .file()
            .flush_records()
            .with_context(|| format!("flushing {format} output at end of capture"))
    }

    /// Write interface 0's IDB from the constructor-supplied source if no
    /// packet has established one yet. No-op for classic pcap and for a
    /// pcapng file that already has an interface.
    ///
    /// The IDB is written even when no source name is known, because a
    /// pcapng section with no Interface Description Block at all is not
    /// merely uninformative: libpcap refuses to open it ("the capture file
    /// has no Interface Description Blocks"), so an export that happened to
    /// contain no packets would be unreadable by sipnab itself, by tcpdump,
    /// and by every other libpcap consumer.
    fn ensure_pcapng_interface(&mut self) -> Result<()> {
        let WriterBackend::PcapNg(writer) = &mut self.backend else {
            return Ok(());
        };
        if !self.interfaces.is_empty() {
            return Ok(());
        }
        let name = self.default_source.as_deref();
        let idb_bytes = writer
            .write_pcapng_block(build_idb(self.link_type_raw, name))
            .map_err(|e| anyhow::anyhow!("PCAP-NG IDB write error: {e}"))?;
        self.bytes_written += idb_bytes as u64;
        self.interfaces.push(InterfaceEntry {
            name: name.map(str::to_string),
            link_type: self.link_type_raw,
        });
        Ok(())
    }

    /// Force rotation to a new output file.
    ///
    /// Closes the current file and opens a new one with an incremented
    /// sequence number appended to the base filename. A pcapng rotation
    /// re-emits the SHB plus IDBs for every interface seen so far (in the
    /// same id order), so each split file is self-contained.
    ///
    /// # Errors
    ///
    /// Fails when the old file cannot be completed or the new sequenced file
    /// cannot be created. The old file then stays the one written to.
    ///
    /// # Side effects
    ///
    /// Completes the old file BEFORE the new one appears, so that whoever
    /// waits for the new name finds the old file whole, creates the new file
    /// with its header in it, closes the old one, resets `bytes_written` (to the new file's SHB+IDB header size for
    /// pcapng, 0 for classic pcap), resets `dsb_written`/`file_opened_at`, and
    /// logs the rotation at info level.
    pub fn rotate(&mut self) -> Result<()> {
        // The file about to be closed must be readable on its own, and a
        // pcapng section with no IDB is not — see
        // [`ensure_pcapng_interface`](Self::ensure_pcapng_interface). Only
        // reachable when rotation fires before the first packet (a duration
        // split, or SIGUSR1 on an idle capture).
        self.ensure_pcapng_interface()?;
        // Checked here, not left to the drop below: that discards the error,
        // and a full disk then cost the old file its last packets unsaid.
        self.flush_at(Instant::now())?;

        let new_path = rotated_path(&self.base_path, self.sequence + 1);

        tracing::info!(
            "Rotating output to '{}' (seq={}, wrote {} bytes in {:?})",
            new_path.display(),
            self.sequence + 1,
            self.bytes_written,
            self.file_opened_at.elapsed(),
        );

        // Close the old file by replacing its backend.
        let (backend, header_bytes) = if self.use_pcapng {
            create_pcapng_backend(
                &new_path,
                &self.interfaces,
                self.provenance.as_deref(),
                self.create,
                self.export_mode,
            )?
        } else {
            (
                WriterBackend::Pcap(RawPcapWriter::create(
                    &new_path,
                    self.link_type_raw,
                    self.create,
                )?),
                0,
            )
        };
        self.backend = backend;
        self.sequence += 1;
        // Only once the new file exists: a rotation that failed above left
        // the old file open, still counted by `bytes_written` alone.
        self.closed_files_bytes = self.closed_files_bytes.saturating_add(self.bytes_written);
        self.bytes_written = header_bytes;
        self.dsb_written = false;
        self.file_opened_at = Instant::now();
        self.in_file = 0;
        // The header now, not with the first packet: until it is there the new
        // file is not a capture file to anything that opens it. A failure here
        // comes back with the next flush.
        let _ = self.backend.file().flush_records();

        // Only now, with the previous backend dropped — which is what flushes
        // and closes its file — may anything be considered for deletion.
        // Unlinking a file whose writer is still open succeeds on Unix and
        // silently discards every byte still buffered for it.
        self.enforce_retention(new_path);

        Ok(())
    }

    /// Record the file just opened, then delete the oldest files THIS writer
    /// created until at most `keep_last` remain.
    ///
    /// A no-op without a bound, structurally: nothing is ever recorded, so
    /// there is nothing that could be popped and deleted.
    ///
    /// # Arguments
    ///
    /// * `opened` — the file rotation has just created, now the newest.
    ///
    /// # Side effects
    ///
    /// Removes files from disk and names each one at info level. A removal
    /// that fails is reported and the file left in place: the bound is a
    /// target this run holds where it can, never a reason to escalate against
    /// the operator's filesystem.
    fn enforce_retention(&mut self, opened: PathBuf) {
        let Some(keep) = self.keep_last else {
            return;
        };
        self.created.push_back(opened);
        while self.created.len() > keep as usize {
            let Some(oldest) = self.created.pop_front() else {
                break;
            };
            match std::fs::remove_file(&oldest) {
                Ok(()) => {
                    self.splits_deleted += 1;
                    tracing::info!(
                        "Deleted '{}' to keep the last {keep} split file(s) \
                         (--split-keep): {} deleted so far this run",
                        oldest.display(),
                        self.splits_deleted,
                    );
                }
                Err(e) => tracing::warn!(
                    "Could not delete '{}' under --split-keep {keep}: {e}. \
                     The file stays, so this run keeps more than {keep}.",
                    oldest.display(),
                ),
            }
        }
    }

    /// Check whether any rotation condition is met: a pending SIGUSR1
    /// request, the size cap, or the duration cap. Returns `true` if the next
    /// write should go to a fresh file.
    ///
    /// SIGUSR1 rotates a file with no packet in it too: whoever sends it waits
    /// for the next name, and the empty file is a valid capture. The duration
    /// cap does not: a silent link would fill the directory with empty files,
    /// and `--split-keep` would delete the ones with packets for them.
    ///
    /// # Side effects
    ///
    /// Reading the SIGUSR1 flag consumes the pending rotation request (the
    /// signal module's check-and-clear); logs the trigger at debug level.
    fn should_rotate(&self) -> bool {
        // SIGUSR1-triggered rotation
        if self.on_signal && signals::rotation_requested() {
            tracing::debug!("Rotation triggered by SIGUSR1");
            return true;
        }

        // Size-based rotation
        if let Some(max_bytes) = self.max_file_bytes
            && self.bytes_written >= max_bytes
        {
            tracing::debug!(
                "Rotation triggered by size ({} >= {max_bytes})",
                self.bytes_written,
            );
            return true;
        }

        // Duration-based rotation
        if let Some(max_dur) = self.max_file_duration
            && self.in_file > 0
            && self.file_opened_at.elapsed() >= max_dur
        {
            tracing::debug!("Rotation triggered by duration ({:?})", max_dur);
            return true;
        }

        false
    }
}

/// Producer string embedded in exported pcapng metadata (SHB UserApplication,
/// IDB description), e.g. `"sipnab 0.4.4"`.
fn app_version() -> String {
    #[cfg(test)]
    if FIXED_PRODUCER.with(std::cell::Cell::get) {
        return "sipnab 0.0.0-golden".to_string();
    }
    format!("sipnab {}", env!("CARGO_PKG_VERSION"))
}

/// The OS named in exported pcapng metadata (SHB and IDB).
fn host_os() -> &'static str {
    #[cfg(test)]
    if FIXED_PRODUCER.with(std::cell::Cell::get) {
        return "golden-os";
    }
    std::env::consts::OS
}

#[cfg(test)]
thread_local! {
    /// Set by the writer goldens for the length of one test on its thread:
    /// the version and OS strings then stay the same across releases and
    /// hosts, so a golden file holds byte for byte.
    static FIXED_PRODUCER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Create a PCAP-NG backend whose Section Header and Interface Description
/// blocks carry self-describing metadata (SNB-0001): the producing application
/// and OS in the SHB, and the OS, a human description, and — when known — the
/// capture interface name in each IDB. Without this, `tshark` shows
/// `Interface name: unknown` and `capinfos` reports no application/OS.
///
/// Writes one IDB per entry of `interfaces` in table order, so the block
/// order matches the `interface_id`s the writer stamps on EPBs (a rotated
/// file re-emits every interface seen so far and stays self-contained).
/// Returns the backend plus the on-disk SHB+IDB header size, which counts
/// toward `--split filesize:N` accounting.
fn create_pcapng_backend(
    path: &Path,
    interfaces: &[InterfaceEntry],
    provenance: Option<&str>,
    mode: crate::new_file::CreateMode,
    export_mode: PcapExportMode,
) -> Result<(WriterBackend, u64)> {
    // The session keys in the file open every call it holds, and sipnab
    // refuses to read a key log other users can read.
    let file = if export_mode.include_dsb() {
        crate::new_file::open_owner_only(path, mode)
    } else {
        crate::new_file::open_for_write(path, mode, 0o666)
    }
    .with_context(|| format!("Failed to create output file '{}'", path.display()))?;
    let buf_writer = RecordFile::new(file);

    // Section Header Block with producer + OS, so the file is self-describing.
    //
    // The optional comment is #106: an export lands on someone's disk and the
    // engineer opening it never saw the tool description, never read the docs,
    // and has no reason to suspect the frames were rebuilt. `capinfos` and
    // Wireshark both surface `opt_comment`, so it reaches THAT reader rather
    // than only the agent that asked for the file.
    let mut options = vec![
        SectionHeaderOption::UserApplication(Cow::Owned(app_version())),
        SectionHeaderOption::OS(Cow::Borrowed(host_os())),
    ];
    if let Some(note) = provenance {
        options.push(SectionHeaderOption::Common(CommonOption::Comment(
            Cow::Owned(note.to_string()),
        )));
    }
    let section = SectionHeaderBlock {
        endianness: Endianness::native(),
        options,
        ..Default::default()
    };

    // Measure the SHB's serialized size by writing the same section into a
    // throwaway Vec (the crate's constructor doesn't report it, and flushing
    // the real file to seek would defeat its buffering).
    let shb_bytes = PcapFileNgWriter::with_section_header(Vec::new(), section.clone())
        .map_err(|e| anyhow::anyhow!("Failed to measure PCAP-NG section header: {e}"))?
        .into_inner()
        .len() as u64;

    let mut writer = PcapFileNgWriter::with_section_header(buf_writer, section)
        .map_err(|e| anyhow::anyhow!("Failed to create PCAP-NG writer: {e}"))?;

    let mut header_bytes = shb_bytes;
    for entry in interfaces {
        let idb = build_idb(entry.link_type, entry.name.as_deref());
        let idb_bytes = writer
            .write_pcapng_block(idb)
            .map_err(|e| anyhow::anyhow!("Failed to write PCAP-NG interface block: {e}"))?;
        header_bytes += idb_bytes as u64;
    }

    Ok((WriterBackend::PcapNg(writer), header_bytes))
}

/// Build an Interface Description Block carrying self-describing metadata:
/// a human description and the OS always, nanosecond timestamp resolution,
/// and the interface name when known (capture device for live, input source
/// for replay).
fn build_idb(link_type: i32, name: Option<&str>) -> InterfaceDescriptionBlock<'static> {
    let mut options = vec![
        InterfaceDescriptionOption::IfDescription(Cow::Owned(format!("{} capture", app_version()))),
        InterfaceDescriptionOption::IfOs(Cow::Borrowed(host_os())),
        // pcap-file encodes EPB timestamps at the resolution the interface
        // declares, and sipnab's timestamps are nanoseconds, so the
        // interface declares 10^-9. Without the option, readers assume the
        // pcapng default of microseconds, and pcap-file would cut every
        // timestamp to microseconds.
        InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
    ];
    if let Some(name) = name.filter(|n| !n.is_empty()) {
        options.push(InterfaceDescriptionOption::IfName(Cow::Owned(
            name.to_string(),
        )));
    }
    InterfaceDescriptionBlock {
        linktype: DataLink::from(link_type as u32),
        snaplen: 0xFFFF,
        options,
    }
}

/// Name a pcap link-layer type for an error an operator has to act on.
///
/// The number alone ("1" vs "113") says nothing to someone holding two
/// captures and wondering which one disagrees, so every link type sipnab
/// decodes is named; anything else is reported as its bare DLT value, which
/// is still what `capinfos` and Wireshark will show.
///
/// DLT 0 and DLT 108 are named separately rather than sharing a "loopback"
/// label: they differ in exactly one way that matters when two captures
/// disagree — DLT 0's address family is in host byte order and DLT 108's is
/// always big-endian — so collapsing them would hide the one detail an
/// operator comparing a Linux capture against a BSD one needs to see.
fn describe_link_type(link_type: i32) -> String {
    match link_type {
        0 => "NULL/loopback (DLT 0)".to_string(),
        1 => "Ethernet (DLT 1)".to_string(),
        12 | 14 | 101 => format!("raw IP (DLT {link_type})"),
        108 => "OpenBSD loopback (DLT 108)".to_string(),
        113 => "Linux SLL (DLT 113)".to_string(),
        276 => "Linux SLL2 (DLT 276)".to_string(),
        other => format!("DLT {other}"),
    }
}

/// Whether an output at `path` can be opened before there is anything to write:
/// a regular file, or a name nothing holds yet.
#[must_use]
pub fn opens_before_the_first_packet(path: &Path) -> bool {
    std::fs::metadata(path).map_or(true, |m| m.is_file())
}

/// The operator-facing report for an output file that could not be created or
/// written: the whole cause chain, plus — when the root cause is a permission
/// refusal and this process had dropped privileges — which user it runs as
/// and the three ways out.
///
/// The chain matters because the writer's errors are layered: `{e}` on an
/// `anyhow::Error` prints only the outermost context (`Failed to create output
/// file '<path>'`), which names the file and drops the `io::Error` that says
/// why. The path comes from that context, so the report names the file the
/// writer actually tried, including a split file the caller never saw.
///
/// # Arguments
///
/// * `err` — the writer's error, with its context chain intact.
/// * `dropped_to` — the user privileges were dropped to, when a drop
///   happened ([`crate::privilege::dropped_to`] at the call sites).
pub fn describe_output_error(err: &anyhow::Error, dropped_to: Option<&str>) -> String {
    let refused = err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    });
    match dropped_to {
        Some(user) if refused => format!(
            "{err:#}. sipnab dropped privileges to user '{user}' before opening output; \
             make the directory writable by that user (e.g. install -d -o {user} <dir>), \
             pass --user <name> for a user that can write there, or --no-priv-drop."
        ),
        _ => format!("{err:#}"),
    }
}

/// How a run creates one of its output paths, which decides what the
/// permission check before capture has to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    /// A file opened in place: an existing file must be writable, and a new
    /// one needs its parent directory, which must already exist.
    File,
    /// A file replaced by writing a temporary beside it and renaming it into
    /// place, so the parent directory must be writable whether or not the
    /// file exists.
    ReplacedFile,
    /// A file created only if it does not exist (`O_EXCL`): an existing path
    /// is refused, and a new one needs its parent directory, which must
    /// already exist.
    NewFile,
    /// A directory created with its missing parents and then filled, so the
    /// nearest existing ancestor (or the directory itself) must be a writable
    /// directory.
    Dir,
}

/// Whether THIS process, as the user it runs as now, could create `path` the
/// way `kind` says it will be created.
///
/// Called after the privilege drop and before the first packet, so an output
/// the drop user cannot create fails the run at startup rather than when the
/// first packet or the first finished call arrives. It creates, truncates and
/// removes nothing: the check is `faccessat(2)` with `AT_EACCESS`, which asks
/// the kernel about the effective user, so a read-only filesystem, an ACL or
/// a missing parent are all answered by the same rules the later `open` meets.
///
/// # Errors
///
/// The `io::Error` the later creation would have met: `PermissionDenied`,
/// `NotFound` for a missing parent, `NotADirectory` or `IsADirectory` for a
/// path of the wrong type, or `ReadOnlyFilesystem`.
pub fn check_output_creatable(path: &Path, kind: OutputKind) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let parent_of = |p: &Path| -> PathBuf {
        match p.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        }
    };
    let writable_dir = |dir: &Path| -> std::io::Result<()> {
        if !std::fs::metadata(dir)?.is_dir() {
            return Err(Error::new(
                ErrorKind::NotADirectory,
                format!("'{}' is not a directory", dir.display()),
            ));
        }
        effective_access(dir, AccessWanted::WriteAndSearch)
    };
    match (std::fs::metadata(path), kind) {
        (Ok(meta), OutputKind::File | OutputKind::ReplacedFile) if meta.is_dir() => Err(
            Error::new(ErrorKind::IsADirectory, "the output path is a directory"),
        ),
        (Ok(_), OutputKind::File) => effective_access(path, AccessWanted::Write),
        (Ok(_), OutputKind::NewFile) => Err(Error::new(
            ErrorKind::AlreadyExists,
            "it already exists and sipnab will not write over it",
        )),
        (Ok(_) | Err(_), OutputKind::ReplacedFile) => writable_dir(&parent_of(path)),
        (Ok(_), OutputKind::Dir) => writable_dir(path),
        (Err(e), _) if e.kind() != ErrorKind::NotFound => Err(e),
        (Err(_), OutputKind::File | OutputKind::NewFile) => writable_dir(&parent_of(path)),
        (Err(_), OutputKind::Dir) => {
            // `create_dir_all` makes every missing level, so the nearest
            // ancestor that exists is the directory that has to admit it.
            let mut ancestor = parent_of(path);
            while std::fs::symlink_metadata(&ancestor).is_err() {
                ancestor = parent_of(&ancestor);
                if ancestor == Path::new(".") || ancestor == Path::new("/") {
                    break;
                }
            }
            writable_dir(&ancestor)
        }
    }
}

/// The access [`effective_access`] asks the kernel about.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AccessWanted {
    /// Read a file.
    Read,
    /// Read and rewrite a file.
    ReadAndWrite,
    /// Write to an existing file.
    Write,
    /// Create or remove entries in a directory.
    WriteAndSearch,
    /// List a directory and open the entries in it.
    ReadAndSearch,
}

/// `faccessat(2)` with `AT_EACCESS`: whether the EFFECTIVE user may access
/// `path`, which after a privilege drop is the drop user.
#[cfg(unix)]
pub(crate) fn effective_access(path: &Path, wanted: AccessWanted) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mode = match wanted {
        AccessWanted::Read => libc::R_OK,
        AccessWanted::ReadAndWrite => libc::R_OK | libc::W_OK,
        AccessWanted::Write => libc::W_OK,
        AccessWanted::WriteAndSearch => libc::W_OK | libc::X_OK,
        AccessWanted::ReadAndSearch => libc::R_OK | libc::X_OK,
    };
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the
    // call, and faccessat only reads it. On libc: on a kernel older than 5.8
    // the C library works the answer out for a process whose real and
    // effective ids differ, where rustix fails with ENOSYS.
    let rc = unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), mode, libc::AT_EACCESS) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// No `faccessat` here: the later `open` reports any refusal instead.
#[cfg(not(unix))]
pub(crate) fn effective_access(_path: &Path, _wanted: AccessWanted) -> std::io::Result<()> {
    Ok(())
}

/// Generate a rotated filename from a base path and sequence number.
///
/// `output.pcap` with sequence 1 becomes `output_00001.pcap`.
/// If there is no extension, the sequence is appended directly.
fn rotated_path(base: &Path, sequence: u32) -> PathBuf {
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("capture");
    let ext = base.extension().and_then(|s| s.to_str()).unwrap_or("pcap");
    let parent = base.parent().unwrap_or_else(|| Path::new("."));

    parent.join(format!("{stem}_{sequence:05}.{ext}"))
}

/// Whether the file named `name` is `base` itself or one of its rotations
/// (`rotated_path`): `output.pcap`, or `output_00001.pcap` with five or
/// more digits.
///
/// The one rule for which files a `-O` base wrote, so the fleet history's
/// pruning ([`crate::app::fleet_drill::prune`]) and its drill-down read
/// exactly the names this writer gives and no other file in the directory.
#[must_use]
pub fn is_rotation_of(base: &Path, name: &str) -> bool {
    if base.file_name().and_then(|n| n.to_str()) == Some(name) {
        return true;
    }
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("capture");
    let ext = base.extension().and_then(|s| s.to_str()).unwrap_or("pcap");
    let Some(digits) = name
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix('_'))
        .and_then(|rest| rest.strip_suffix(ext))
        .and_then(|rest| rest.strip_suffix('.'))
    else {
        return false;
    };
    digits.len() >= 5 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Bytes in the unit every `filesize:N` condition counts in.
///
/// **MiB, not MB**, and the same judgement `-B/--buffer` records: the help
/// text, the man page and `docs/cli-reference.md` all say MiB, an operator
/// reading "100" means the figure their filesystem browser will show them, and
/// a decimal megabyte makes `--autostop filesize:100` stop 4.9 MiB early —
/// which nothing reports, because a capture that stopped when asked looks
/// exactly like a capture that stopped when asked.
///
/// Both `filesize:N` conditions read this one constant so the two spellings of
/// the same word cannot mean two different sizes again.
pub const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Convert a size in MiB to bytes, saturating rather than wrapping.
///
/// Saturating because the input is an operator-typed `u64`: `filesize:N` for a
/// large enough N overflows the multiplication, and a wrapped threshold is a
/// capture that stops on its first packet.
#[must_use]
pub fn mib_to_bytes(mib: u64) -> u64 {
    mib.saturating_mul(BYTES_PER_MIB)
}

/// Parse a `--split` value into rotation parameters.
///
/// Supported formats:
/// - `filesize:N` — rotate after N mebibytes (see [`BYTES_PER_MIB`])
/// - `duration:N` — rotate after N seconds
///
/// Returns `(max_file_bytes, max_file_duration)`.
pub fn parse_split(split: &str) -> Result<(Option<u64>, Option<std::time::Duration>)> {
    let parts: Vec<&str> = split.splitn(2, ':').collect();
    if parts.len() != 2 {
        anyhow::bail!("Invalid --split format: '{split}'. Expected 'filesize:N' or 'duration:N'");
    }

    let key = parts[0];
    let value: u64 = parts[1]
        .parse()
        .with_context(|| format!("Invalid --split value: '{}'", parts[1]))?;
    if value == 0 {
        anyhow::bail!("--split {key} must be > 0, got 0 (a 0 rotates on every packet)");
    }

    match key {
        "filesize" => Ok((Some(mib_to_bytes(value)), None)),
        "duration" => Ok((None, Some(std::time::Duration::from_secs(value)))),
        _ => anyhow::bail!("Unknown --split condition: '{key}'. Expected 'filesize' or 'duration'"),
    }
}

/// Tests for the pcap/pcapng writer: NRB/DSB blocks, rotation, split parsing,
/// timestamp fidelity, and write-failure surfacing.
#[cfg(test)]
mod tests {
    use super::*;

    /// Whether this test process runs as root, for which mode bits grant
    /// everything and a permission refusal cannot be staged.
    fn running_as_root() -> bool {
        crate::app::run_provenance::effective_uid() == 0
    }

    /// A writable directory accepts every kind of output and is left exactly
    /// as it was: the check creates nothing.
    #[test]
    fn a_writable_directory_passes_the_output_check_and_is_left_untouched() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        for kind in [
            OutputKind::File,
            OutputKind::ReplacedFile,
            OutputKind::NewFile,
            OutputKind::Dir,
        ] {
            check_output_creatable(&dir.path().join("out"), kind)?;
            check_output_creatable(&dir.path().join("a/b/c"), OutputKind::Dir)?;
        }
        check_output_creatable(dir.path(), OutputKind::Dir)?;
        assert_eq!(
            std::fs::read_dir(dir.path())?.count(),
            0,
            "the check must not create anything"
        );
        Ok(())
    }

    /// A file whose parent directory does not exist cannot be created, as
    /// root or not, so the check refuses it with the error `open` would meet.
    #[test]
    fn a_file_under_a_missing_directory_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("missing").join("out.pcap");
        for kind in [
            OutputKind::File,
            OutputKind::ReplacedFile,
            OutputKind::NewFile,
        ] {
            let err = check_output_creatable(&path, kind)
                .err()
                .ok_or("a missing parent must be refused")?;
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{kind:?}: {err}");
        }
        Ok(())
    }

    /// A file sipnab must create fresh is refused when anything is already
    /// at its path, and the existing file is left as it was.
    #[test]
    fn a_new_file_output_refuses_an_existing_path() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("map.tsv");
        std::fs::write(&file, b"earlier")?;
        for path in [file.as_path(), dir.path()] {
            let err = check_output_creatable(path, OutputKind::NewFile)
                .err()
                .ok_or("an existing path must be refused")?;
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists,
                "{}: {err}",
                path.display()
            );
        }
        assert_eq!(std::fs::read(&file)?, b"earlier");
        Ok(())
    }

    /// A path of the wrong type is refused: a directory where a file goes,
    /// and a regular file where a directory has to be created.
    #[test]
    fn a_path_of_the_wrong_type_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        assert!(
            check_output_creatable(dir.path(), OutputKind::File).is_err(),
            "a directory cannot be opened as the output file"
        );
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x")?;
        assert!(
            check_output_creatable(&file.join("spool"), OutputKind::Dir).is_err(),
            "a directory cannot be created under a regular file"
        );
        assert!(
            check_output_creatable(&file, OutputKind::Dir).is_err(),
            "a regular file is not a directory to fill"
        );
        Ok(())
    }

    /// A directory the effective user may not write refuses every kind of
    /// output with `PermissionDenied`, the refusal a run dropped to `nobody`
    /// meets in a `root:root 0755` directory. Mode bits do not bind root, so
    /// as root the refusal cannot be staged and the test says so and returns.
    #[test]
    fn a_directory_the_effective_user_cannot_write_is_refused() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        if !crate::test_prereq::not_root(running_as_root()) {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked)?;
        std::fs::write(locked.join("existing.pcap"), b"")?;
        std::fs::set_permissions(
            locked.join("existing.pcap"),
            std::fs::Permissions::from_mode(0o444),
        )?;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555))?;
        let cases = [
            (locked.join("new.pcap"), OutputKind::File),
            (locked.join("existing.pcap"), OutputKind::File),
            (locked.join("new.vcon.json"), OutputKind::ReplacedFile),
            (locked.join("spool"), OutputKind::Dir),
            (locked.clone(), OutputKind::Dir),
        ];
        let mut outcomes = Vec::new();
        for (path, kind) in &cases {
            outcomes.push((path.clone(), *kind, check_output_creatable(path, *kind)));
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))?;
        for (path, kind, outcome) in outcomes {
            let err = outcome
                .err()
                .ok_or_else(|| format!("{} ({kind:?}) must be refused", path.display()))?;
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{} ({kind:?}): {err}",
                path.display()
            );
        }
        Ok(())
    }

    type TestError = Box<dyn std::error::Error>;

    /// A Name Resolution Block written into a PCAP-NG capture must survive a
    /// round trip: reading the file back recovers the IP → name mappings. This
    /// is the write half of the name-resolution feature (the read half powers
    /// loading names from a capture on open).
    #[test]
    fn pcapng_name_resolution_block_round_trips() -> Result<(), TestError> {
        use std::collections::HashMap;
        use std::net::IpAddr;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("names.pcapng");
        let entries: Vec<(IpAddr, Vec<String>)> = vec![
            ("10.0.0.1".parse()?, vec!["sbc-edge".to_string()]),
            ("2001:db8::1".parse()?, vec!["core6".to_string()]),
        ];
        {
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)
                .map_err(|e| format!("create pcapng writer: {e:?}"))?;
            w.write_name_resolution_block(&entries)
                .map_err(|e| format!("write NRB: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;
        }

        let meta = crate::capture::pcapng_meta::read_pcapng_metadata(&path)
            .map_err(|e| format!("read metadata: {e:?}"))?;
        let names: HashMap<IpAddr, String> = meta.names.into_iter().collect();
        assert_eq!(
            names
                .get(&"10.0.0.1".parse::<IpAddr>()?)
                .map(String::as_str),
            Some("sbc-edge")
        );
        assert_eq!(
            names
                .get(&"2001:db8::1".parse::<IpAddr>()?)
                .map(String::as_str),
            Some("core6")
        );
        Ok(())
    }

    /// Writing a Name Resolution Block to a plain (non-PCAP-NG) capture is a
    /// no-op, not an error — NRBs only exist in the -ng format.
    #[test]
    fn name_resolution_block_skipped_for_plain_pcap() -> Result<(), TestError> {
        use std::net::IpAddr;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("plain.pcap");
        let mut w = PcapWriter::with_format(&path, 1, None, None, false, PcapExportMode::Raw)
            .map_err(|e| format!("create pcap writer: {e:?}"))?;
        let entries: Vec<(IpAddr, Vec<String>)> =
            vec![("10.0.0.1".parse()?, vec!["x".to_string()])];
        assert!(w.write_name_resolution_block(&entries).is_ok());
        w.finish().map_err(|e| format!("finish: {e:?}"))?;
        Ok(())
    }

    /// ENOSPC regression tests using /dev/full, which fails every write
    /// with "No space left on device" without filling a real disk.
    #[cfg(target_os = "linux")]
    mod write_failure {
        use super::*;
        use crate::capture::packet::Packet;

        /// Build a 64-byte zero-filled Ethernet packet stamped "now".
        fn small_packet() -> Packet {
            Packet::new(
                chrono::Utc::now(),
                vec![0u8; 64],
                64,
                64,
                Some("test0".to_string()),
                1, // LINKTYPE_ETHERNET
            )
        }

        /// Sustained writes to a full disk must surface as an Err from
        /// write(), never a panic or silent success forever.
        #[test]
        fn sustained_writes_to_full_disk_error_out() -> Result<(), TestError> {
            let mut w = PcapWriter::with_format(
                Path::new("/dev/full"),
                1,
                None,
                None,
                true, // pcapng (buffered) — the interesting backend
                PcapExportMode::Raw,
            )
            .map_err(|e| format!("open /dev/full (writes are buffered): {e:?}"))?;

            let pkt = small_packet();
            // The buffer holds 256 KiB; well under 4096 × 64B writes
            // the buffer must spill to the device and hit ENOSPC.
            let failed = (0..4096).any(|_| w.write(&pkt).is_err());
            assert!(failed, "writing 256 KiB to /dev/full must surface an error");
            Ok(())
        }

        /// A small tail of packets can sit in the buffer when capture
        /// ends; Drop discards flush errors silently. finish() must
        /// surface the deferred failure so the operator learns the file
        /// is incomplete.
        #[test]
        fn finish_surfaces_deferred_flush_error() -> Result<(), TestError> {
            let mut w = PcapWriter::with_format(
                Path::new("/dev/full"),
                1,
                None,
                None,
                true,
                PcapExportMode::Raw,
            )
            .map_err(|e| format!("open /dev/full: {e:?}"))?;

            // One small packet: stays buffered, write() reports Ok.
            let _ = w.write(&small_packet());

            let result = w.finish();
            assert!(
                result.is_err(),
                "finish() must report the deferred ENOSPC, got Ok"
            );
            Ok(())
        }
    }

    /// Field-capture regression: pcapng files written by sipnab carried
    /// NANOSECOND timestamp ticks while the IDB declared (by omission)
    /// MICROSECOND resolution — every reader (sipnab, capinfos, wireshark)
    /// saw all times ×1000: a real 42 ms PDD displayed as 41972 ms and a
    /// ~3-minute capture spanned "46 hours" (year 58484). A write→read
    /// round trip through sipnab's own reader must preserve timestamps.
    #[test]
    fn pcapng_roundtrip_preserves_timestamps() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("roundtrip.pcapng");
        // The real capture's first packet time: 2026-07-07 12:42:46.117182 UTC
        let ts0 = chrono::DateTime::from_timestamp(1_783_428_166, 117_182_000)
            .ok_or("the timestamp is in range")?;
        let ts1 = ts0 + chrono::TimeDelta::milliseconds(1_500); // +1.5 s
        {
            let mut w = PcapWriter::with_format(
                &path,
                1,
                None,
                None,
                true, // pcapng
                PcapExportMode::Raw,
            )?;
            for ts in [ts0, ts1] {
                w.write(&Packet::new(ts, vec![0u8; 64], 64, 64, None, 1))?;
            }
            w.finish()?;
        }

        let data = std::fs::read(&path)?;
        let reader = crate::capture::pcap_reader::PcapReader::new(&data)?;
        let pkts: Vec<_> = reader.collect();
        assert_eq!(pkts.len(), 2);
        for (pkt, want) in pkts.iter().zip([ts0, ts1]) {
            let got = chrono::DateTime::from_timestamp(
                pkt.timestamp_secs as i64,
                pkt.timestamp_usecs * 1000,
            )
            .ok_or("the timestamp is in range")?;
            assert_eq!(
                got, want,
                "round-tripped timestamp must equal the written one \
                 (ns ticks require if_tsresol=9 in the IDB)"
            );
        }
        Ok(())
    }

    /// The writer's own context over a raw OS error, the shape
    /// `std::fs::File::create` failing inside the writer produces.
    fn create_error(path: &str, errno: i32) -> anyhow::Error {
        anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
            .context(format!("Failed to create output file '{path}'"))
    }

    /// rtp03: root dropped to `nobody`, which may not write the directory. The
    /// report names the file, the OS error, the user, and all three remedies.
    #[test]
    fn a_permission_refusal_after_a_drop_names_the_user_and_the_remedies() -> Result<(), TestError>
    {
        let e = create_error("/var/tmp/e2e/rtp03.pcap", libc::EACCES);
        let m = describe_output_error(&e, Some("nobody"));
        assert!(
            m.starts_with("Failed to create output file '/var/tmp/e2e/rtp03.pcap': "),
            "{m}"
        );
        assert!(m.contains("Permission denied (os error 13)"), "{m}");
        assert!(m.contains("dropped privileges to user 'nobody'"), "{m}");
        assert!(m.contains("install -d -o nobody"), "{m}");
        assert!(m.contains("--user <name>"), "{m}");
        assert!(m.contains("--no-priv-drop"), "{m}");
        // The whole report, pinned: this is the line the operator reads.
        assert_eq!(
            m,
            "Failed to create output file '/var/tmp/e2e/rtp03.pcap': Permission denied \
             (os error 13). sipnab dropped privileges to user 'nobody' before opening \
             output; make the directory writable by that user (e.g. install -d -o nobody \
             <dir>), pass --user <name> for a user that can write there, or --no-priv-drop."
        );
        Ok(())
    }

    /// The user named is the one passed, not a hard-coded default.
    #[test]
    fn the_hint_names_the_user_actually_dropped_to() -> Result<(), TestError> {
        let e = create_error("/srv/cap/a.pcap", libc::EACCES);
        let m = describe_output_error(&e, Some("sipcap"));
        assert!(m.contains("user 'sipcap'"), "{m}");
        assert!(m.contains("install -d -o sipcap"), "{m}");
        assert!(!m.contains("nobody"), "{m}");
        Ok(())
    }

    /// A missing directory is not a privilege problem, even after a drop:
    /// the OS error, and no hint that would send the operator the wrong way.
    #[test]
    fn a_missing_directory_gets_no_privilege_hint() -> Result<(), TestError> {
        let e = create_error("/nope/out.pcap", libc::ENOENT);
        let m = describe_output_error(&e, Some("nobody"));
        assert!(m.contains("'/nope/out.pcap'"), "{m}");
        assert!(m.contains("No such file or directory"), "{m}");
        assert!(!m.contains("dropped privileges"), "{m}");
        Ok(())
    }

    /// A refusal with no drop (sipnab run unprivileged, or `--no-priv-drop`)
    /// is the operator's own account: the OS error, no user hint.
    #[test]
    fn a_permission_refusal_without_a_drop_gets_no_user_hint() -> Result<(), TestError> {
        let e = create_error("/root/out.pcap", libc::EACCES);
        let m = describe_output_error(&e, None);
        assert!(m.contains("Permission denied (os error 13)"), "{m}");
        assert!(!m.contains("dropped privileges"), "{m}");
        assert!(!m.contains("--no-priv-drop"), "{m}");
        Ok(())
    }

    /// The refusal is found anywhere in the chain, not only at its root
    /// position: a further context layered on top must not hide it.
    #[test]
    fn a_refusal_under_another_context_still_gets_the_hint() -> Result<(), TestError> {
        let e = create_error("/srv/cap/a.pcap", libc::EACCES).context("rotating output");
        let m = describe_output_error(&e, Some("nobody"));
        assert!(m.contains("Permission denied (os error 13)"), "{m}");
        assert!(m.contains("dropped privileges to user 'nobody'"), "{m}");
        Ok(())
    }

    /// The real writer, not a synthesized chain: creating a file in a missing
    /// directory yields a report naming the path and the OS error.
    #[test]
    fn the_real_writer_error_reports_its_cause() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("absent").join("x.pcap");
        let Err(e) = PcapWriter::new(&path, 1, None, None) else {
            return Err("creating in a missing directory must fail".into());
        };
        let m = describe_output_error(&e, None);
        assert!(m.contains(&path.display().to_string()), "{m}");
        assert!(m.contains("No such file or directory"), "{m}");
        Ok(())
    }

    /// `output.pcap` + sequence N yields `output_0000N.pcap`.
    #[test]
    fn rotated_path_with_extension() -> Result<(), TestError> {
        let base = PathBuf::from("/tmp/output.pcap");
        assert_eq!(
            rotated_path(&base, 1),
            PathBuf::from("/tmp/output_00001.pcap")
        );
        assert_eq!(
            rotated_path(&base, 42),
            PathBuf::from("/tmp/output_00042.pcap")
        );
        Ok(())
    }

    /// The fleet history reads and prunes the base and its numbered
    /// rotations, and no other file of the directory.
    #[test]
    fn rotation_names_are_the_base_and_its_numbered_files_only() {
        let base = Path::new("/var/sipnab/out.pcap");
        for name in ["out.pcap", "out_00001.pcap", "out_123456.pcap"] {
            assert!(
                is_rotation_of(base, name),
                "{name} is a file the writer names"
            );
        }
        for name in [
            "out_0001.pcap",
            "out_00001.pcapng",
            "out_0000a.pcap",
            "other_00001.pcap",
            "out_00001.pcap.gz",
            "out.pcap.bak",
            "out__00001.pcap",
        ] {
            assert!(
                !is_rotation_of(base, name),
                "{name} is no file the writer names"
            );
        }
        assert!(
            rotated_path(base, 7).file_name().and_then(|n| n.to_str()) == Some("out_00007.pcap")
                && is_rotation_of(base, "out_00007.pcap"),
            "the rule reads back the name rotated_path gives"
        );
    }

    /// A base path without an extension gets the default `.pcap` appended.
    #[test]
    fn rotated_path_no_extension() -> Result<(), TestError> {
        let base = PathBuf::from("/tmp/capture");
        // When there's no extension, file_stem is "capture" and extension defaults to "pcap"
        assert_eq!(
            rotated_path(&base, 3),
            PathBuf::from("/tmp/capture_00003.pcap")
        );
        Ok(())
    }

    /// `filesize:50` parses as a 50 MB size cap and no duration cap.
    #[test]
    fn parse_split_filesize() -> Result<(), TestError> {
        let (bytes, dur) = parse_split("filesize:50")?;
        assert_eq!(bytes, Some(52_428_800));
        assert!(dur.is_none());
        Ok(())
    }

    /// The two `filesize:N` conditions read N in the same unit.
    ///
    /// `--split filesize:N` and `--autostop filesize:N` are spelled
    /// identically and both measure the same output file, so an operator reads
    /// them as one setting. They were two independent multiplications by
    /// 1 000 000 while `-B/--buffer` had already been corrected to MiB, and
    /// nothing held them together. Asserted against the shared conversion
    /// rather than against a literal, so a third site cannot reintroduce a
    /// second unit without failing here.
    #[test]
    fn split_and_autostop_filesize_agree_on_the_unit() -> Result<(), TestError> {
        let (bytes, _) =
            parse_split("filesize:7").map_err(|e| format!("filesize:7 parses: {e:?}"))?;
        assert_eq!(
            bytes,
            Some(mib_to_bytes(7)),
            "--split filesize must measure MiB, as its help text and the docs say"
        );
        let (_, threshold) = crate::app::bootstrap::parse_autostop("filesize:7")
            .map_err(|e| format!("filesize:7 parses: {e:?}"))?;
        assert_eq!(
            threshold,
            Some(mib_to_bytes(7)),
            "--autostop filesize must reach the same byte threshold as --split"
        );
        Ok(())
    }

    /// `duration:300` parses as a 300-second cap and no size cap.
    #[test]
    fn parse_split_duration() -> Result<(), TestError> {
        let (bytes, dur) = parse_split("duration:300")?;
        assert!(bytes.is_none());
        assert_eq!(dur, Some(std::time::Duration::from_secs(300)));
        Ok(())
    }

    /// Unknown keys, missing values, and non-numeric values are errors.
    #[test]
    fn parse_split_invalid() -> Result<(), TestError> {
        assert!(parse_split("bogus:5").is_err());
        assert!(parse_split("filesize").is_err());
        assert!(parse_split("filesize:abc").is_err());
        Ok(())
    }

    /// A split threshold of 0 is rejected: `filesize:0` rotates on every byte
    /// and `duration:0` on every packet, filling a directory with empty files.
    #[test]
    fn parse_split_rejects_zero() -> Result<(), TestError> {
        assert!(parse_split("filesize:0").is_err());
        assert!(parse_split("duration:0").is_err());
        // A positive threshold still parses.
        assert!(parse_split("filesize:10").is_ok());
        assert!(parse_split("duration:60").is_ok());
        Ok(())
    }

    /// The DSB body layout is `TLSK` type, LE length, data, zero padding.
    #[test]
    fn dsb_body_format() -> Result<(), TestError> {
        let keylog = b"CLIENT_RANDOM abcd1234 deadbeef\n";
        let mut body = Vec::new();
        body.extend_from_slice(&0x544c534bu32.to_le_bytes());
        body.extend_from_slice(&(keylog.len() as u32).to_le_bytes());
        body.extend_from_slice(keylog);
        let pad = (4 - (keylog.len() % 4)) % 4;
        body.resize(body.len() + pad, 0);

        // Verify TLS Key Log type
        assert_eq!(&body[0..4], &0x544c534bu32.to_le_bytes());
        // Verify length
        assert_eq!(&body[4..8], &(keylog.len() as u32).to_le_bytes());
        // Verify data
        assert_eq!(&body[8..8 + keylog.len()], keylog);
        Ok(())
    }

    /// The nanosecond conversion in the pcapng write path falls back to 0
    /// for far-future (i64 overflow) and pre-epoch timestamps, no panic.
    #[test]
    fn pcapng_timestamp_nanos_overflow_no_panic() -> Result<(), TestError> {
        // Verify the nanos conversion used in PcapNg write path handles
        // timestamps where timestamp_nanos_opt() returns None (i64 overflow)
        // or values that don't fit in u64 (negative). The fix uses
        // .and_then(|n| u64::try_from(n).ok()).unwrap_or(0).
        use chrono::DateTime;

        // Year 2554+: timestamp_nanos_opt() returns None because nanoseconds
        // exceed i64::MAX (~292 years from epoch = ~year 2262).
        let far_future = DateTime::from_timestamp(20_000_000_000, 999_999_999)
            .ok_or("valid far-future timestamp")?;

        // Replicate the exact conversion from PcapWriter::write
        let nanos: u64 = far_future
            .timestamp_nanos_opt()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0);

        // timestamp_nanos_opt returns None for dates past ~2262, so fallback to 0
        assert_eq!(nanos, 0, "far-future timestamp should fall back to 0 nanos");

        // Also verify a normal timestamp works correctly
        let normal =
            DateTime::from_timestamp(1_700_000_000, 500_000_000).ok_or("valid normal timestamp")?;
        let normal_nanos: u64 = normal
            .timestamp_nanos_opt()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0);
        assert_eq!(
            normal_nanos, 1_700_000_000_500_000_000u64,
            "normal timestamp nanos should be exact"
        );

        // Pre-epoch timestamp: nanos would be negative (fails u64::try_from)
        let pre_epoch = DateTime::from_timestamp(-1, 0).ok_or("valid pre-epoch timestamp")?;
        let pre_nanos: u64 = pre_epoch
            .timestamp_nanos_opt()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0);
        assert_eq!(
            pre_nanos, 0,
            "pre-epoch timestamp should fall back to 0 nanos"
        );
        Ok(())
    }

    /// Each mode has one name, the name parses back to that mode, and no two
    /// modes share a name. `ALL` is the one list the CLI's accepted values,
    /// the parser and the `-O` log line read.
    #[test]
    fn every_export_mode_has_one_name_and_parses_back() -> Result<(), TestError> {
        let names: Vec<&str> = PcapExportMode::ALL.iter().map(|m| m.name()).collect();
        assert_eq!(names, ["decrypted", "encrypted+dsb", "raw"]);
        for mode in PcapExportMode::ALL {
            assert_eq!(
                PcapExportMode::parse_mode(mode.name()),
                Some(mode),
                "{mode:?}"
            );
        }
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            names.len(),
            "two modes share a name: {names:?}"
        );
        Ok(())
    }

    /// `parse_mode` maps the three CLI strings; anything else yields `None`.
    #[test]
    fn pcap_export_mode_parse() -> Result<(), TestError> {
        assert_eq!(
            PcapExportMode::parse_mode("decrypted"),
            Some(PcapExportMode::Decrypted)
        );
        assert_eq!(PcapExportMode::parse_mode("raw"), Some(PcapExportMode::Raw));
        assert_eq!(
            PcapExportMode::parse_mode("encrypted+dsb"),
            Some(PcapExportMode::EncryptedWithDsb)
        );
        assert_eq!(
            PcapExportMode::parse_mode("bogus"),
            None,
            "Unrecognized mode should return None"
        );
        assert_eq!(
            PcapExportMode::parse_mode(""),
            None,
            "Empty string should return None"
        );
        Ok(())
    }

    /// Only `Raw` mode excludes DSB blocks from the output.
    #[test]
    fn pcap_export_mode_include_dsb() -> Result<(), TestError> {
        assert!(
            !PcapExportMode::Decrypted.include_dsb(),
            "Decrypted mode must not authorize embedding secrets"
        );
        assert!(
            PcapExportMode::EncryptedWithDsb.include_dsb(),
            "EncryptedWithDsb mode should include DSB"
        );
        assert!(
            !PcapExportMode::Raw.include_dsb(),
            "Raw mode should NOT include DSB"
        );
        Ok(())
    }

    /// Byte-for-byte goldens of every file shape the writer produces.
    ///
    /// The fixtures under `tests/fixtures/pcap-writer-golden/` were written by
    /// this module with the `pcap-file` 2.0 encoder, before the move to 3.0.
    /// A change of the encoding library, or of the writer, that changes one
    /// byte of an output file fails here and names the first byte that
    /// differs. The producer strings that change with every release and every
    /// host (the version in the SHB and IDB, the OS) are fixed for the length
    /// of each test by [`FixedProducer`], so the goldens hold across releases
    /// and on macOS.
    ///
    /// `SIPNAB_GOLDEN_APPLY=1` rewrites the fixtures. Do that only for an
    /// intended change of the file format, and say so in the commit.
    ///
    /// The writer writes pcapng in the host's byte order; every host sipnab
    /// is built and tested on is little-endian, which the fixtures are.
    #[cfg(target_endian = "little")]
    mod golden {
        use super::*;
        use crate::capture::packet::Packet;
        use chrono::{DateTime, TimeZone as _, Utc};

        /// Where the fixtures live.
        const DIR: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pcap-writer-golden"
        );

        /// Fixes the producer strings for this thread until dropped.
        struct FixedProducer;

        impl FixedProducer {
            fn new() -> Self {
                FIXED_PRODUCER.with(|f| f.set(true));
                Self
            }
        }

        impl Drop for FixedProducer {
            fn drop(&mut self) {
                FIXED_PRODUCER.with(|f| f.set(false));
            }
        }

        /// A UTC instant `secs` seconds and `nanos` nanoseconds past the epoch.
        fn at(secs: i64, nanos: u32) -> Result<DateTime<Utc>, TestError> {
            Utc.timestamp_opt(secs, nanos)
                .single()
                .ok_or_else(|| format!("{secs}.{nanos} is a valid instant").into())
        }

        /// A frame of `len` bytes of `byte`, `origlen` long on the wire.
        fn frame(
            when: DateTime<Utc>,
            byte: u8,
            len: usize,
            origlen: usize,
            source: Option<&str>,
            link_type: i32,
        ) -> Packet {
            Packet::new(
                when,
                vec![byte; len],
                len,
                origlen,
                source.map(str::to_string),
                link_type,
            )
        }

        /// The frames every single-interface golden carries: an ordinary
        /// one, one with sub-microsecond time, one truncated on capture, one
        /// stamped before the epoch, and one whose nanosecond count needs the
        /// high timestamp word.
        fn frames(source: Option<&str>, link_type: i32) -> Result<Vec<Packet>, TestError> {
            Ok(vec![
                frame(at(1_700_000_000, 0)?, 0x11, 60, 60, source, link_type),
                frame(
                    at(1_700_000_001, 123_456_789)?,
                    0x22,
                    41,
                    41,
                    source,
                    link_type,
                ),
                frame(
                    at(1_700_000_002, 999_999_999)?,
                    0x33,
                    20,
                    1514,
                    source,
                    link_type,
                ),
                frame(at(-5, 0)?, 0x44, 3, 3, source, link_type),
                frame(at(4_102_444_800, 1)?, 0x55, 7, 7, source, link_type),
            ])
        }

        /// Compare `bytes` with the fixture `name`, or rewrite the fixture
        /// under `SIPNAB_GOLDEN_APPLY`.
        fn check(name: &str, bytes: &[u8]) -> Result<(), TestError> {
            let path = Path::new(DIR).join(name);
            if std::env::var_os("SIPNAB_GOLDEN_APPLY").is_some() {
                std::fs::create_dir_all(DIR)?;
                std::fs::write(&path, bytes)?;
                return Ok(());
            }
            let want = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if want != bytes {
                let at = want
                    .iter()
                    .zip(bytes)
                    .position(|(a, b)| a != b)
                    .unwrap_or(want.len().min(bytes.len()));
                return Err(format!(
                    "{name}: the writer's output differs from the golden at byte {at} \
                     (golden {} bytes, written {} bytes)",
                    want.len(),
                    bytes.len()
                )
                .into());
            }
            Ok(())
        }

        /// Read the file the writer wrote and compare it with its golden; a
        /// pcapng writer's byte count must also be the file's length.
        fn check_file(name: &str, path: &Path, counted: Option<u64>) -> Result<(), TestError> {
            let bytes = std::fs::read(path)?;
            if let Some(counted) = counted {
                assert_eq!(
                    counted,
                    bytes.len() as u64,
                    "{name}: bytes_written must be the length of the file"
                );
            }
            check(name, &bytes)
        }

        /// Classic pcap, Ethernet, five frames.
        #[test]
        fn classic_pcap_ethernet() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcap");
            let mut w = PcapWriter::new(&path, 1, None, None)?;
            for p in frames(None, 1)? {
                w.write(&p)?;
            }
            w.finish()?;
            drop(w);
            check_file("classic-ethernet.pcap", &path, None)
        }

        /// Classic pcap, Linux cooked capture, the link type in the header.
        #[test]
        fn classic_pcap_linux_sll() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcap");
            let mut w = PcapWriter::new(&path, 113, None, None)?;
            for p in frames(None, 113)? {
                w.write(&p)?;
            }
            w.finish()?;
            drop(w);
            check_file("classic-linux-sll.pcap", &path, None)
        }

        /// Classic pcap split in two by `rotate`: both files.
        #[test]
        fn classic_pcap_rotated() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcap");
            let mut w = PcapWriter::new(&path, 1, None, None)?;
            let all = frames(None, 1)?;
            w.write(&all[0])?;
            w.rotate()?;
            w.write(&all[1])?;
            w.finish()?;
            drop(w);
            check_file("classic-rotated-first.pcap", &path, None)?;
            check_file(
                "classic-rotated-second.pcap",
                &dir.path().join("out_00001.pcap"),
                None,
            )
        }

        /// pcapng from a named device: SHB, one IDB with the name, five EPBs.
        #[test]
        fn pcapng_named_interface() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_interface(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::Raw,
                Some("eth0"),
            )?;
            for p in frames(None, 1)? {
                w.write(&p)?;
            }
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-named-interface.pcapng", &path, Some(counted))
        }

        /// pcapng with no interface name: the IDB carries no `if_name`.
        #[test]
        fn pcapng_unnamed_interface() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
            for p in frames(None, 1)? {
                w.write(&p)?;
            }
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-unnamed-interface.pcapng", &path, Some(counted))
        }

        /// pcapng with no frames at all: SHB and the constructor's IDB.
        #[test]
        fn pcapng_without_frames() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_interface(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::Raw,
                Some("lo"),
            )?;
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-without-frames.pcapng", &path, Some(counted))
        }

        /// pcapng whose SHB carries the provenance `opt_comment`.
        #[test]
        fn pcapng_with_provenance() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_provenance(
                &path,
                1,
                PcapWriterOptions {
                    max_file_bytes: None,
                    max_file_duration: None,
                    pcapng: true,
                    export_mode: PcapExportMode::Decrypted,
                    interface: Some("sip.pcap"),
                    // 13 bytes: the option needs padding.
                    provenance: Some("rebuilt frame".to_string()),
                    create: crate::new_file::CreateMode::Replace,
                },
            )?;
            for p in frames(None, 1)? {
                w.write(&p)?;
            }
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-provenance.pcapng", &path, Some(counted))
        }

        /// pcapng from two sources and two link types: an IDB per
        /// (source, link type), written where each first appears.
        #[test]
        fn pcapng_interfaces_interleaved() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
            let t = at(1_700_000_000, 5)?;
            w.write(&frame(t, 1, 10, 10, Some("a.pcap"), 1))?;
            w.write(&frame(t, 2, 11, 11, Some("b.pcap"), 1))?;
            w.write(&frame(t, 3, 12, 12, Some("a.pcap"), 113))?;
            w.write(&frame(t, 4, 13, 13, Some("a.pcap"), 1))?;
            w.write(&frame(t, 5, 14, 14, None, 113))?;
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-interfaces-interleaved.pcapng", &path, Some(counted))
        }

        /// pcapng EPBs with one, two and no `opt_comment`s.
        #[test]
        fn pcapng_packet_comments() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
            let all = frames(None, 1)?;
            let note = crate::annotate::pcapng::EpbComment::on_original_frame(
                &crate::annotate::NoteText::new("the 183 with new SDP")
                    .map_err(|e| format!("a valid note: {e:?}"))?,
            );
            w.write_labeled(&all[0], "rebuilt by sipnab")?;
            w.write_annotated(
                &all[1],
                &[
                    note,
                    crate::annotate::pcapng::EpbComment::fixed_label("abc"),
                ],
            )?;
            w.write_annotated(&all[2], &[])?;
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-packet-comments.pcapng", &path, Some(counted))
        }

        /// pcapng with a Name Resolution Block: IPv4 and IPv6 records, one
        /// with two names, and the block's `opt_comment`.
        #[test]
        fn pcapng_name_resolution() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
            let entries: Vec<(std::net::IpAddr, Vec<String>)> = vec![
                ("192.0.2.10".parse()?, vec!["sbc-edge".to_string()]),
                (
                    "2001:db8::1".parse()?,
                    vec!["core6".to_string(), "core6.example.com".to_string()],
                ),
                ("198.51.100.7".parse()?, vec!["a".to_string()]),
            ];
            w.write_name_resolution_block(&entries)?;
            w.write(&frames(None, 1)?[0])?;
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            // The count includes the NRB's 132 bytes (backlog
            // SPLIT-COUNT-MISSES-NRB-DSB): 376 is the length of the golden
            // file, measured with `stat -c %s` on the fixture.
            assert_eq!(
                counted, 376,
                "bytes_written must be the golden file's 376 bytes"
            );
            check_file("pcapng-name-resolution.pcapng", &path, None)
        }

        /// pcapng with a Decryption Secrets Block whose secret needs padding,
        /// written through the export mode's own path.
        #[test]
        fn pcapng_decryption_secrets() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let keylog = dir.path().join("keys.txt");
            // 63 bytes: the block needs one byte of padding.
            std::fs::write(
                &keylog,
                b"CLIENT_RANDOM 00112233445566778899aabbccddeeff 0011223344556677\n",
            )?;
            let mut w = PcapWriter::with_format(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::EncryptedWithDsb,
            )?;
            w.maybe_write_keylog_dsb(&keylog)?;
            w.write(&frames(None, 1)?[0])?;
            w.write_dsb(b"SERVER_HANDSHAKE_TRAFFIC_SECRET aa bb\n")?;
            w.write(&frames(None, 1)?[1])?;
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            // The count includes both DSBs' 144 bytes (backlog
            // SPLIT-COUNT-MISSES-NRB-DSB): 464 is the length of the golden
            // file, measured with `stat -c %s` on the fixture.
            assert_eq!(
                counted, 464,
                "bytes_written must be the golden file's 464 bytes"
            );
            check_file("pcapng-decryption-secrets.pcapng", &path, None)
        }

        /// pcapng split in two by `rotate`: the second file repeats the SHB
        /// (with its provenance) and every IDB the first had.
        #[test]
        fn pcapng_rotated() -> Result<(), TestError> {
            let _fixed = FixedProducer::new();
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let mut w = PcapWriter::with_provenance(
                &path,
                1,
                PcapWriterOptions {
                    max_file_bytes: None,
                    max_file_duration: None,
                    pcapng: true,
                    export_mode: PcapExportMode::Raw,
                    interface: Some("eth0"),
                    provenance: Some("split".to_string()),
                    create: crate::new_file::CreateMode::Replace,
                },
            )?;
            let t = at(1_700_000_000, 7)?;
            w.write(&frame(t, 1, 10, 10, None, 1))?;
            w.write(&frame(t, 2, 11, 11, Some("eth1"), 113))?;
            w.rotate()?;
            w.write(&frame(t, 3, 12, 12, Some("eth1"), 113))?;
            w.finish()?;
            let counted = w.bytes_written();
            drop(w);
            check_file("pcapng-rotated-first.pcapng", &path, None)?;
            check_file(
                "pcapng-rotated-second.pcapng",
                &dir.path().join("out_00001.pcapng"),
                Some(counted),
            )
        }
    }
    // ── End-to-end write / read-back / rotate / DSB ─────────────────────
    /// End-to-end tests: write files, read them back, rotate, and embed
    /// metadata/DSB blocks.
    mod roundtrip {
        use super::*;
        use crate::capture::packet::Packet;

        /// Build a `len`-byte packet filled with `byte`, stamped "now".
        fn pkt(byte: u8, len: usize) -> Packet {
            Packet::new(chrono::Utc::now(), vec![byte; len], len, len, None, 1)
        }

        /// Three packets written as plain pcap read back via libpcap, and the
        /// byte counter matches.
        #[test]
        fn pcap_write_and_read_back() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcap");

            let mut w = PcapWriter::new(&path, 1, None, None)?;
            assert_eq!(w.export_mode(), PcapExportMode::Raw);
            for i in 0..3u8 {
                w.write(&pkt(i, 50))?;
            }
            // Each classic-pcap record is a 16-byte header plus the 50-byte
            // payload, so --split accounting must see 3 * 66 = 198, not the
            // payload-only 150.
            assert_eq!(w.bytes_written(), 198);
            w.finish()?;

            // Re-open with libpcap and count the packets back.
            let mut cap =
                pcap::Capture::from_file(&path).map_err(|e| format!("reopen pcap: {e:?}"))?;
            let mut count = 0;
            while cap.next_packet().is_ok() {
                count += 1;
                if count > 10 {
                    break;
                }
            }
            assert_eq!(count, 3, "all three packets should round-trip");
            Ok(())
        }

        /// Writing a DSB (once — the second call is a no-op) plus packets
        /// produces a file opening with the pcapng SHB magic.
        #[test]
        fn pcapng_write_with_dsb_produces_valid_file() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcapng");
            let keylog = dir.path().join("keys.txt");
            std::fs::write(&keylog, b"CLIENT_RANDOM aabbccdd 00112233\n")?;

            let mut w = PcapWriter::with_format(
                &path,
                1,
                None,
                None,
                true, // pcapng
                PcapExportMode::EncryptedWithDsb,
            )?;

            // First call writes the DSB; the second is a no-op (already written).
            w.maybe_write_keylog_dsb(&keylog)?;
            w.maybe_write_keylog_dsb(&keylog)?;

            for i in 0..2u8 {
                w.write(&pkt(i, 40))?;
            }
            w.finish()?;

            // The PCAP-NG Section Header Block opens with block type 0x0A0D0D0A.
            let bytes = std::fs::read(&path)?;
            assert!(bytes.len() > 28, "file should have content");
            assert_eq!(&bytes[0..4], &0x0A0D0D0Au32.to_le_bytes());
            Ok(())
        }

        /// A file that holds session keys is its owner's alone, and so is every
        /// file it rotates to; one without keys has the umask's mode.
        #[cfg(unix)]
        #[test]
        fn a_file_with_session_keys_is_owner_only() -> Result<(), TestError> {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| -> std::io::Result<u32> {
                Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
            };
            let dir = tempfile::tempdir()?;
            let by_umask = dir.path().join("umask");
            std::fs::write(&by_umask, b"")?;
            for (name, export_mode, want) in [
                ("keys.pcapng", PcapExportMode::EncryptedWithDsb, 0o600),
                ("raw.pcapng", PcapExportMode::Raw, mode(&by_umask)?),
            ] {
                let path = dir.path().join(name);
                let mut w = PcapWriter::with_format(&path, 1, None, None, true, export_mode)?;
                w.write(&pkt(0, 40))?;
                w.rotate()?;
                w.write(&pkt(1, 40))?;
                w.finish()?;
                assert_eq!(mode(&path)?, want, "{name}");
                assert_eq!(mode(&rotated_path(&path, 1))?, want, "{name}, rotated");
            }
            Ok(())
        }

        /// A file opened before the first packet takes that packet's link type,
        /// in either format, and is read back whole.
        #[test]
        fn a_file_opened_early_takes_the_first_packets_link_type() -> Result<(), TestError> {
            for pcapng in [false, true] {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("early");
                let mut w =
                    PcapWriter::with_format(&path, 1, None, None, pcapng, PcapExportMode::Raw)?
                        .before_the_first_packet()?;
                assert!(std::fs::metadata(&path)?.len() >= 24, "the header is there");
                for n in 0..2 {
                    let mut packet = pkt(n, 40);
                    packet.link_type = 113;
                    w.write(&packet)?;
                }
                w.finish()?;
                let mut read = pcap::Capture::from_file(&path)?;
                assert_eq!(read.get_datalink().0, 113, "pcapng: {pcapng}");
                let mut packets = 0;
                while read.next_packet().is_ok() {
                    packets += 1;
                }
                assert_eq!(packets, 2, "pcapng: {pcapng}");
            }
            Ok(())
        }

        /// IPv4 and IPv6 NRB records (with multiple names) survive a write
        /// and read back through the `pcap-file` reader.
        #[test]
        fn name_resolution_block_round_trips() -> Result<(), TestError> {
            use pcap_file::pcapng::PcapNgReader;
            use pcap_file::pcapng::blocks::name_resolution::Record;
            use std::net::IpAddr;

            let dir = tempfile::tempdir()?;
            let path = dir.path().join("names.pcapng");
            let v6: IpAddr = "2001:db8::1".parse()?;
            {
                let mut w =
                    PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
                let entries = vec![
                    (IpAddr::from([10, 0, 0, 2]), vec!["sbc-edge".to_string()]),
                    (v6, vec!["v6".to_string(), "v6.example.com".to_string()]),
                ];
                w.write_name_resolution_block(&entries)?;
                w.write(&pkt(0, 40))?;
                w.finish()?;
            }

            // Read the NRB back and confirm both records survive with names.
            let bytes = std::fs::read(&path)?;
            let mut reader = PcapNgReader::new(&bytes[..])?;
            let mut v4_names: Vec<String> = Vec::new();
            let mut v6_count = 0;
            while let Some(Ok((block, _))) = reader.next_block() {
                if let Some(nrb) = block.into_name_resolution() {
                    for rec in &nrb.records {
                        match rec {
                            Record::Ipv4(r) if r.ip_addr.octets() == [10, 0, 0, 2] => {
                                v4_names = r.names.iter().map(|n| n.to_string()).collect();
                            }
                            Record::Ipv6(r) => v6_count = r.names.len(),
                            _ => {}
                        }
                    }
                }
            }
            assert_eq!(v4_names, vec!["sbc-edge".to_string()]);
            assert_eq!(v6_count, 2, "IPv6 record should carry both names");
            Ok(())
        }

        // ── Operator notes as packet comments ──────────────────────────

        /// A note comment for a writer test.
        fn note_comment(text: &str) -> Result<crate::annotate::pcapng::EpbComment, TestError> {
            Ok(crate::annotate::pcapng::EpbComment::on_original_frame(
                &crate::annotate::NoteText::new(text)
                    .map_err(|e| format!("a valid note: {e:?}"))?,
            ))
        }

        /// Each Enhanced Packet Block's `opt_comment`s beside its frame bytes.
        type EpbComments = Vec<(Vec<String>, Vec<u8>)>;

        /// The `opt_comment`s on every Enhanced Packet Block, in frame order,
        /// plus each frame's bytes.
        fn epb_comments(path: &Path) -> Result<EpbComments, TestError> {
            use pcap_file::pcapng::PcapNgReader;
            use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketOption;
            let bytes = std::fs::read(path).map_err(|e| format!("read: {e:?}"))?;
            let mut reader = PcapNgReader::new(&bytes[..]).map_err(|e| format!("pcapng: {e:?}"))?;
            let mut out = Vec::new();
            while let Some(block) = reader.next_block() {
                let (block, _) = block.map_err(|e| format!("every block parses: {e:?}"))?;
                if let Some(epb) = block.into_enhanced_packet() {
                    let comments = epb
                        .options
                        .iter()
                        .filter_map(|o| match o {
                            EnhancedPacketOption::Common(
                                pcap_file::pcapng::blocks::opt_common::CommonOption::Comment(c),
                            ) => Some(c.to_string()),
                            _ => None,
                        })
                        .collect();
                    out.push((comments, epb.data.to_vec()));
                }
            }
            Ok(out)
        }

        /// A note written on a frame reads back as THAT frame's comment, a
        /// frame given two carries both, and a frame given none carries none.
        ///
        /// Read with `pcap-file`, the reader the rest of this module is tested
        /// against, rather than through the writer's own state: the only
        /// version of a comment that matters is the one in the file.
        #[test]
        fn a_note_reads_back_as_the_comment_on_its_own_frame() -> Result<(), TestError> {
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let path = dir.path().join("notes.pcapng");
            {
                let mut w =
                    PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)
                        .map_err(|e| format!("writer: {e:?}"))?;
                w.write(&pkt(0, 40))
                    .map_err(|e| format!("plain frame: {e:?}"))?;
                w.write_annotated(&pkt(1, 41), &[note_comment("one")?])
                    .map_err(|e| format!("one note: {e:?}"))?;
                w.write_annotated(&pkt(2, 42), &[note_comment("two")?, note_comment("three")?])
                    .map_err(|e| format!("two notes: {e:?}"))?;
                w.finish().map_err(|e| format!("finish: {e:?}"))?;
            }
            let frames = epb_comments(&path)?;
            assert_eq!(frames.len(), 3, "every frame is written");
            assert_eq!(frames[0].0, Vec::<String>::new(), "no note, no comment");
            assert_eq!(frames[1].0, vec!["[operator note] one".to_string()]);
            assert_eq!(
                frames[2].0,
                vec![
                    "[operator note] two".to_string(),
                    "[operator note] three".to_string()
                ]
            );
            // The comment rides beside the bytes; it does not change them.
            assert_eq!(frames[1].1, vec![1u8; 41]);
            assert_eq!(frames[2].1, vec![2u8; 42]);
            Ok(())
        }

        /// Wireshark shows the note as the frame's comment.
        ///
        /// An outside reader, because the person this is for opens the file in
        /// Wireshark, not in `pcap-file`. Run through `tshark` when this host
        /// has it; when it does not, the test says so out loud and checks
        /// nothing it cannot. Its configuration directory is pointed at the
        /// test's own temporary directory, so no profile of the user's is read.
        #[test]
        fn tshark_shows_the_note_as_the_frame_comment() -> Result<(), TestError> {
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let path = dir.path().join("notes.pcapng");
            {
                let mut w =
                    PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)
                        .map_err(|e| format!("writer: {e:?}"))?;
                w.write(&pkt(0, 40))
                    .map_err(|e| format!("plain frame: {e:?}"))?;
                w.write_annotated(&pkt(1, 40), &[note_comment("the 183 with the new SDP")?])
                    .map_err(|e| format!("note: {e:?}"))?;
                w.finish().map_err(|e| format!("finish: {e:?}"))?;
            }
            let run = std::process::Command::new("tshark")
                .args(["-n", "-r"])
                .arg(&path)
                .args(["-T", "fields", "-e", "frame.comment"])
                .env("HOME", dir.path())
                .env("XDG_CONFIG_HOME", dir.path())
                .env("WIRESHARK_CONFIG_DIR", dir.path())
                .output();
            let probe = match run {
                Ok(out) => Ok(out),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Err(format!("tshark is not on PATH: {e}"))
                }
                Err(e) => return Err(format!("tshark would not start: {e}").into()),
            };
            let Some(out) = crate::test_prereq::check(
                "tshark",
                crate::test_prereq::Need::Optional(
                    "tshark comes with Wireshark, which a contributor's host may not have; \
                     CI's Linux runners install it, and the pcap-file round trip above runs \
                     either way.",
                ),
                probe,
            )?
            else {
                return Ok(());
            };
            assert!(
                out.status.success(),
                "tshark refused the file: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let text = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(
                lines,
                ["", "[operator note] the 183 with the new SDP"],
                "tshark must show no comment on the first frame and the note on the second"
            );
            Ok(())
        }

        /// A note bound for classic pcap is refused, never dropped.
        ///
        /// Classic pcap has no comment field anywhere. Writing the frame and
        /// losing the note would hand the operator a file that looks annotated
        /// to them and is not, so the frame is refused with the note, the
        /// error names pcapng, and the file holds only what was written whole.
        #[test]
        fn a_note_bound_for_classic_pcap_is_refused_not_dropped() -> Result<(), TestError> {
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let path = dir.path().join("classic.pcap");
            let mut w =
                PcapWriter::new(&path, 1, None, None).map_err(|e| format!("writer: {e:?}"))?;
            let err = w
                .write_annotated(&pkt(1, 40), &[note_comment("lost?")?])
                .err()
                .ok_or("classic pcap cannot carry a note")?;
            let msg = format!("{err:#}");
            assert!(
                msg.contains("pcapng"),
                "the error must name the remedy: {msg}"
            );
            w.write(&pkt(2, 40))
                .map_err(|e| format!("a frame with no note still writes: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;

            let mut cap = pcap::Capture::from_file(&path).map_err(|e| format!("reopen: {e:?}"))?;
            let mut frames = Vec::new();
            while let Ok(p) = cap.next_packet() {
                frames.push(p.data.to_vec());
            }
            assert_eq!(
                frames,
                vec![vec![2u8; 40]],
                "the refused frame was not written without its note"
            );
            Ok(())
        }

        /// A frame given no note is written exactly as `write` writes it.
        ///
        /// `write` is `write_annotated` with no comments; this pins that the
        /// empty case adds no option block, so every existing export is
        /// byte-for-byte what it was.
        #[test]
        fn an_empty_comment_list_writes_the_same_bytes_as_write() -> Result<(), TestError> {
            let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
            let a = dir.path().join("a.pcapng");
            let b = dir.path().join("b.pcapng");
            let stamp = pkt(7, 60);
            {
                let mut w = PcapWriter::with_format(&a, 1, None, None, true, PcapExportMode::Raw)
                    .map_err(|e| format!("writer: {e:?}"))?;
                w.write(&stamp).map_err(|e| format!("write: {e:?}"))?;
                w.finish().map_err(|e| format!("finish: {e:?}"))?;
                let mut w = PcapWriter::with_format(&b, 1, None, None, true, PcapExportMode::Raw)
                    .map_err(|e| format!("writer: {e:?}"))?;
                w.write_annotated(&stamp, &[])
                    .map_err(|e| format!("write: {e:?}"))?;
                w.finish().map_err(|e| format!("finish: {e:?}"))?;
            }
            assert_eq!(
                std::fs::read(&a).map_err(|e| format!("a: {e:?}"))?,
                std::fs::read(&b).map_err(|e| format!("b: {e:?}"))?
            );
            Ok(())
        }

        /// The metadata options a pcapng export carries, read back owned.
        struct ExportMetadata {
            /// The SHB's UserApplication option.
            shb_user_app: Option<String>,
            /// The SHB's OS option.
            shb_os: Option<String>,
            /// The first IDB's IfName option.
            if_name: Option<String>,
            /// The first IDB's IfDescription option.
            if_desc: Option<String>,
            /// The first IDB's IfOs option.
            if_os: Option<String>,
        }

        /// Read back the SHB UserApplication/OS and the first IDB's
        /// IfName/IfDescription/IfOs options (owned), for metadata assertions.
        fn read_export_metadata(path: &Path) -> Result<ExportMetadata, TestError> {
            use pcap_file::pcapng::PcapNgReader;
            use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
            use pcap_file::pcapng::blocks::section_header::SectionHeaderOption;

            let bytes = std::fs::read(path)?;
            let mut reader = PcapNgReader::new(&bytes[..])?;
            let (mut app, mut os) = (None, None);
            // The Section Header Block is parsed in `new()` and exposed here;
            // `next_block()` yields only the blocks that follow it.
            for opt in &reader.section().options {
                match opt {
                    SectionHeaderOption::UserApplication(s) => app = Some(s.to_string()),
                    SectionHeaderOption::OS(s) => os = Some(s.to_string()),
                    _ => {}
                }
            }
            let (mut if_name, mut if_desc, mut if_os) = (None, None, None);
            while let Some(Ok((block, _))) = reader.next_block() {
                if let Some(idb) = block.into_interface_description() {
                    for opt in &idb.options {
                        match opt {
                            InterfaceDescriptionOption::IfName(s) => if_name = Some(s.to_string()),
                            InterfaceDescriptionOption::IfDescription(s) => {
                                if_desc = Some(s.to_string())
                            }
                            InterfaceDescriptionOption::IfOs(s) => if_os = Some(s.to_string()),
                            _ => {}
                        }
                    }
                }
            }
            Ok(ExportMetadata {
                shb_user_app: app,
                shb_os: os,
                if_name,
                if_desc,
                if_os,
            })
        }

        /// SNB-0001: the SHB carries app+OS and the IDB carries OS plus a
        /// description, so a headless export is self-describing.
        #[test]
        fn pcapng_export_embeds_app_and_os_metadata() -> Result<(), TestError> {
            // SNB-0001: a headless pcapng export must be self-describing — the SHB
            // carries the producing application + OS, and the IDB an OS + a
            // human description (so capinfos/tshark show real metadata).
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("meta.pcapng");
            {
                let mut w =
                    PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
                w.write(&pkt(0, 40))?;
                w.finish()?;
            }
            let ExportMetadata {
                shb_user_app: app,
                shb_os: os,
                if_desc,
                if_os,
                ..
            } = read_export_metadata(&path)?;
            let app = app.ok_or("SHB UserApplication must be set")?;
            assert!(app.contains("sipnab"), "app = {app:?}");
            assert!(
                app.contains(env!("CARGO_PKG_VERSION")),
                "app has version: {app:?}"
            );
            assert_eq!(os.as_deref(), Some(std::env::consts::OS), "SHB OS");
            assert_eq!(if_os.as_deref(), Some(std::env::consts::OS), "IDB IfOs");
            let desc = if_desc.ok_or("IDB IfDescription must be set")?;
            assert!(desc.contains("sipnab"), "desc = {desc:?}");
            Ok(())
        }

        /// `with_interface(..., Some("eth0"))` records IfName in the IDB.
        #[test]
        fn pcapng_export_records_interface_name() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("iface.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("eth0"),
                )?;
                w.write(&pkt(0, 40))?;
                w.finish()?;
            }
            let if_name = read_export_metadata(&path)?.if_name;
            assert_eq!(if_name.as_deref(), Some("eth0"), "IDB IfName");
            Ok(())
        }

        /// An interface name with unicode, spaces, backslash, and tab
        /// round-trips verbatim through the IDB IfName option.
        #[test]
        fn pcapng_export_interface_name_special_chars_round_trip() -> Result<(), TestError> {
            // Adversarial: a device/source name with unicode, spaces, a
            // backslash, and a tab must round-trip verbatim, never truncate.
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("weird.pcapng");
            let weird = "réseau 0\\1\tπ";
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some(weird),
                )?;
                w.write(&pkt(0, 40))?;
                w.finish()?;
            }
            let if_name = read_export_metadata(&path)?.if_name;
            assert_eq!(if_name.as_deref(), Some(weird));
            Ok(())
        }

        /// An empty interface name records no IfName option while keeping the
        /// description and OS options.
        #[test]
        fn pcapng_export_empty_interface_records_no_name() -> Result<(), TestError> {
            // Boundary: an empty interface name records no IfName (avoids an
            // empty, misleading option) but still carries the description/OS.
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("emptyiface.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some(""),
                )?;
                w.write(&pkt(0, 40))?;
                w.finish()?;
            }
            let ExportMetadata {
                if_name, if_desc, ..
            } = read_export_metadata(&path)?;
            assert!(
                if_name.is_none(),
                "empty interface → no IfName, got {if_name:?}"
            );
            assert!(if_desc.is_some(), "description still present");
            Ok(())
        }

        /// An empty NRB entry list writes nothing and returns `Ok`.
        #[test]
        fn name_resolution_block_empty_is_noop() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("empty.pcapng");
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
            // Empty entries must not error and must not write a block.
            w.write_name_resolution_block(&[])?;
            w.finish()?;
            assert!(path.exists());
            Ok(())
        }

        /// Exceeding a tiny size cap mid-run creates the `_00001` sequenced
        /// rotation file.
        #[test]
        fn size_based_rotation_creates_sequenced_file() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("rot.pcap");

            // Tiny size cap so the third write triggers rotation.
            let mut w = PcapWriter::new(&path, 1, Some(80), None)?;
            for i in 0..5u8 {
                w.write(&pkt(i, 50))?;
            }
            w.finish()?;

            assert!(
                dir.path().join("rot_00001.pcap").exists(),
                "rotation should create a sequenced file"
            );
            Ok(())
        }

        /// A manual `rotate()` zeroes the byte counter and opens the
        /// sequenced file.
        #[test]
        fn explicit_rotate_resets_counters() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("man.pcap");
            let mut w = PcapWriter::new(&path, 1, None, None)?;
            w.write(&pkt(0, 50))?;
            // 16-byte pcap record header + 50-byte payload.
            assert_eq!(w.bytes_written(), 66);
            w.rotate()?;
            assert_eq!(w.bytes_written(), 0, "rotate resets the byte counter");
            assert!(dir.path().join("man_00001.pcap").exists());
            Ok(())
        }

        /// `write_dsb` on a plain-pcap backend is a benign no-op.
        #[test]
        fn write_dsb_on_plain_pcap_is_skipped() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("plain.pcap");
            let mut w = PcapWriter::new(&path, 1, None, None)?;
            // Plain pcap backend can't hold a DSB — must be a benign no-op.
            assert!(w.write_dsb(b"CLIENT_RANDOM a b\n").is_ok());
            Ok(())
        }

        /// `maybe_write_keylog_dsb` no-ops cleanly for Raw mode, an empty
        /// keylog, and a missing keylog path.
        #[test]
        fn maybe_write_dsb_handles_raw_empty_and_missing() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;

            // Raw mode never embeds key material -> early return.
            let raw_path = dir.path().join("raw.pcapng");
            let mut w =
                PcapWriter::with_format(&raw_path, 1, None, None, true, PcapExportMode::Raw)?;
            let keylog = dir.path().join("k.txt");
            std::fs::write(&keylog, b"CLIENT_RANDOM a b\n")?;
            w.maybe_write_keylog_dsb(&keylog)?;

            // EncryptedWithDsb but an empty keylog -> the "Ok(empty)" arm.
            let p2 = dir.path().join("e.pcapng");
            let mut w2 = PcapWriter::with_format(
                &p2,
                1,
                None,
                None,
                true,
                PcapExportMode::EncryptedWithDsb,
            )?;
            let empty = dir.path().join("empty.txt");
            std::fs::write(&empty, b"")?;
            w2.maybe_write_keylog_dsb(&empty)?;

            // ...and a missing keylog path -> the Err arm (logged, still Ok).
            w2.maybe_write_keylog_dsb(dir.path().join("nope.txt").as_path())?;
            Ok(())
        }

        // ── Multi-interface pcapng (one IDB per source interface) ───────

        /// A parsed pcapng block reduced to what the multi-interface tests
        /// assert on: IDBs (name + link type) and EPBs (interface_id).
        #[derive(Debug, PartialEq, Eq)]
        enum NgBlock {
            /// Interface Description Block: `if_name` option and link type.
            Idb {
                /// The `if_name` option, if present.
                name: Option<String>,
                /// The declared link-layer type.
                linktype: u32,
            },
            /// Enhanced Packet Block: the interface it references.
            Epb {
                /// The `interface_id` field.
                interface_id: u32,
            },
        }

        /// Parse a written pcapng file into the ordered IDB/EPB sequence
        /// (other block types are skipped).
        fn read_ng_blocks(path: &Path) -> Result<Vec<NgBlock>, TestError> {
            use pcap_file::pcapng::PcapNgReader;
            use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;

            let bytes = std::fs::read(path)?;
            let mut reader = PcapNgReader::new(&bytes[..])?;
            let mut blocks = Vec::new();
            while let Some(block) = reader.next_block() {
                let (block, _) = block.map_err(|e| format!("valid pcapng block: {e:?}"))?;
                if let Some(idb) = block.clone().into_interface_description() {
                    let name = idb.options.iter().find_map(|o| match o {
                        InterfaceDescriptionOption::IfName(s) => Some(s.to_string()),
                        _ => None,
                    });
                    blocks.push(NgBlock::Idb {
                        name,
                        linktype: u32::from(idb.linktype),
                    });
                } else if let Some(epb) = block.into_enhanced_packet() {
                    blocks.push(NgBlock::Epb {
                        interface_id: epb.interface_id,
                    });
                }
            }
            Ok(blocks)
        }

        /// Build a `len`-byte packet tagged with a source `interface` name
        /// and link type, stamped "now".
        fn pkt_on(interface: &str, link_type: i32, len: usize) -> Packet {
            Packet::new(
                chrono::Utc::now(),
                vec![0u8; len],
                len,
                len,
                Some(interface.to_string()),
                link_type,
            )
        }

        /// Interleaved packets from two capture interfaces must produce two
        /// IDBs (in first-appearance order, each carrying its own if_name
        /// and link type) and EPBs that reference the correct interface_id —
        /// not a single IDB with every EPB stamped 0.
        #[test]
        fn pcapng_multi_interface_writes_idb_per_interface_with_correct_epb_ids()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("multi.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("eth0"),
                )?;
                // eth1 uses LINKTYPE_LINUX_SLL (113) to prove the mid-stream
                // IDB records the tagging packet's link type, not the
                // writer-global one.
                w.write(&pkt_on("eth0", 1, 40))?;
                w.write(&pkt_on("eth1", 113, 40))?;
                w.write(&pkt_on("eth0", 1, 40))?;
                w.write(&pkt_on("eth1", 113, 40))?;
                w.finish()?;
            }

            let blocks = read_ng_blocks(&path)?;
            let idbs: Vec<_> = blocks
                .iter()
                .filter_map(|b| match b {
                    NgBlock::Idb { name, linktype } => Some((name.clone(), *linktype)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                idbs,
                vec![
                    (Some("eth0".to_string()), 1),
                    (Some("eth1".to_string()), 113),
                ],
                "one IDB per interface, in first-appearance order"
            );
            let epb_ids: Vec<_> = blocks
                .iter()
                .filter_map(|b| match b {
                    NgBlock::Epb { interface_id } => Some(*interface_id),
                    _ => None,
                })
                .collect();
            assert_eq!(
                epb_ids,
                vec![0, 1, 0, 1],
                "each EPB references its own interface's id"
            );
            Ok(())
        }

        /// pcapng allows IDBs interleaved with packet blocks: when a new
        /// interface first appears mid-stream, its IDB must be written
        /// before that packet's EPB — and the EPBs already written stay
        /// untouched on interface 0.
        #[test]
        fn pcapng_new_interface_idb_written_before_its_first_epb() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("midstream.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("eth0"),
                )?;
                w.write(&pkt_on("eth0", 1, 40))?;
                w.write(&pkt_on("eth0", 1, 40))?;
                w.write(&pkt_on("eth1", 1, 40))?;
                w.finish()?;
            }

            assert_eq!(
                read_ng_blocks(&path)?,
                vec![
                    NgBlock::Idb {
                        name: Some("eth0".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Epb { interface_id: 0 },
                    NgBlock::Epb { interface_id: 0 },
                    NgBlock::Idb {
                        name: Some("eth1".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Epb { interface_id: 1 },
                ],
                "eth1's IDB appears mid-stream, before its first EPB"
            );
            Ok(())
        }

        /// Build a `len`-byte packet with NO source interface name (file
        /// replay, synthetic) on the given link type, stamped "now".
        fn pkt_unnamed(link_type: i32, len: usize) -> Packet {
            Packet::new(
                chrono::Utc::now(),
                vec![0u8; len],
                len,
                len,
                None,
                link_type,
            )
        }

        /// Classic pcap states ONE link type for the whole file, so a frame
        /// captured on a different link layer must be refused, not written.
        ///
        /// Writing it produces a file that opens cleanly and decodes every
        /// such frame with the wrong link layer — the failure mode is a
        /// plausible-looking capture of packets nobody sent, which is worse
        /// than no capture at all. The error has to name both link types and
        /// the format that can carry them.
        #[test]
        fn plain_pcap_refuses_a_foreign_link_type() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("mixed.pcap");
            let mut w = PcapWriter::new(&path, 1, None, None)?;

            // The declared link type is written without complaint.
            w.write(&pkt_unnamed(1, 60))?;
            let after_first = w.bytes_written();

            // A Linux SLL2 frame is not an Ethernet frame.
            let err = w
                .write(&pkt_unnamed(276, 60))
                .err()
                .ok_or("a foreign link type must be refused")?;
            let msg = err.to_string();
            assert!(
                msg.contains("276") && msg.contains("Ethernet"),
                "the error must name both link types: {msg}"
            );
            assert!(
                msg.contains("--pcapng"),
                "the error must name the format that can carry both: {msg}"
            );
            assert_eq!(
                w.bytes_written(),
                after_first,
                "the refused frame must not reach the file"
            );
            Ok(())
        }

        /// A pcapng interface is identified by (name, link type), not name
        /// alone: sources with no name at all — a multi-file input set, whose
        /// packets carry a per-file link type and no interface — still get one
        /// IDB per link type, and each EPB references the interface whose link
        /// type decodes it.
        ///
        /// Keyed on name alone, every unnamed packet landed on interface 0 and
        /// was decoded as the FIRST file's link layer.
        #[test]
        fn pcapng_unnamed_sources_get_an_interface_per_link_type() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("unnamed.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    113,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("first.pcap"),
                )?;
                w.write(&pkt_unnamed(113, 40))?;
                w.write(&pkt_unnamed(1, 40))?;
                w.write(&pkt_unnamed(113, 40))?;
                w.write(&pkt_unnamed(1, 40))?;
                w.finish()?;
            }

            let blocks = read_ng_blocks(&path)?;
            let linktypes: Vec<_> = blocks
                .iter()
                .filter_map(|b| match b {
                    NgBlock::Idb { linktype, .. } => Some(*linktype),
                    _ => None,
                })
                .collect();
            assert_eq!(
                linktypes,
                vec![113, 1],
                "one IDB per link type, in first-appearance order"
            );
            let epb_ids: Vec<_> = blocks
                .iter()
                .filter_map(|b| match b {
                    NgBlock::Epb { interface_id } => Some(*interface_id),
                    _ => None,
                })
                .collect();
            assert_eq!(
                epb_ids,
                vec![0, 1, 0, 1],
                "each frame references the interface whose link type decodes it"
            );
            Ok(())
        }

        /// One named interface that changes link type mid-capture (a device
        /// re-opened as `any`, a bonded link) gets a second IDB under the same
        /// name rather than having its frames decoded as the old link layer.
        #[test]
        fn pcapng_same_interface_new_link_type_gets_its_own_idb() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("relink.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("eth0"),
                )?;
                w.write(&pkt_on("eth0", 1, 40))?;
                w.write(&pkt_on("eth0", 113, 40))?;
                w.finish()?;
            }

            assert_eq!(
                read_ng_blocks(&path)?,
                vec![
                    NgBlock::Idb {
                        name: Some("eth0".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Epb { interface_id: 0 },
                    NgBlock::Idb {
                        name: Some("eth0".to_string()),
                        linktype: 113,
                    },
                    NgBlock::Epb { interface_id: 1 },
                ],
                "same name, new link type => its own interface"
            );
            Ok(())
        }

        /// Two sources at the SAME link type get one IDB each, and every EPB
        /// references the source it actually came from.
        ///
        /// The link-type rule alone separates inputs captured on different
        /// link layers. Two ordinary Ethernet captures collapsed onto the
        /// constructor's interface 0, so the export named `a.pcap` as the
        /// origin of every frame read out of `b.pcap` — a claim the file
        /// makes with no hint that it is a guess.
        #[test]
        fn pcapng_two_sources_same_link_type_get_their_own_idbs() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("twofiles.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("a.pcap"),
                )?;
                w.write(&pkt_on("a.pcap", 1, 40))?;
                w.write(&pkt_on("b.pcap", 1, 40))?;
                w.write(&pkt_on("a.pcap", 1, 40))?;
                w.write(&pkt_on("b.pcap", 1, 40))?;
                w.finish()?;
            }

            assert_eq!(
                read_ng_blocks(&path)?,
                vec![
                    NgBlock::Idb {
                        name: Some("a.pcap".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Epb { interface_id: 0 },
                    NgBlock::Idb {
                        name: Some("b.pcap".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Epb { interface_id: 1 },
                    NgBlock::Epb { interface_id: 0 },
                    NgBlock::Epb { interface_id: 1 },
                ],
                "same link type, different source file => its own interface"
            );
            Ok(())
        }

        /// The first packet's own source names interface 0, even when the
        /// constructor was told something else.
        ///
        /// `-I /captures` hands the writer a DIRECTORY as its capture source,
        /// and no frame was ever captured from a directory. Writing that guess
        /// as interface 0 up front left a phantom interface with no packets on
        /// it in every directory export.
        #[test]
        fn pcapng_first_packet_source_names_interface_zero() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("dirsource.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("/captures"),
                )?;
                w.write(&pkt_on("/captures/a.pcap", 1, 40))?;
                w.finish()?;
            }

            assert_eq!(
                read_ng_blocks(&path)?,
                vec![
                    NgBlock::Idb {
                        name: Some("/captures/a.pcap".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Epb { interface_id: 0 },
                ],
                "the file the frame came from names interface 0, not the -I directory"
            );
            Ok(())
        }

        /// The constructor's source names interface 0 only. A second entry
        /// exists because that packet's source or link type is genuinely
        /// different, so it must not borrow the constructor's name.
        #[test]
        fn pcapng_later_interface_does_not_borrow_the_constructor_source() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("noborrow.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    113,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("first.pcap"),
                )?;
                // Unnamed sources: the first takes the constructor's name,
                // the second (a different link layer) has no established
                // origin and must be recorded as having none.
                w.write(&pkt_unnamed(113, 40))?;
                w.write(&pkt_unnamed(1, 40))?;
                w.finish()?;
            }

            let names: Vec<_> = read_ng_blocks(&path)?
                .into_iter()
                .filter_map(|b| match b {
                    NgBlock::Idb { name, .. } => Some(name),
                    NgBlock::Epb { .. } => None,
                })
                .collect();
            assert_eq!(
                names,
                vec![Some("first.pcap".to_string()), None],
                "only interface 0 may be named by the constructor's source"
            );
            Ok(())
        }

        /// A capture that yielded no packets still records what it was a
        /// capture OF: `finish()` writes interface 0's IDB from the
        /// constructor's source rather than leaving a section that says
        /// nothing about its origin.
        #[test]
        fn pcapng_empty_capture_still_declares_its_source() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("nopackets.pcapng");
            {
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    None,
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("eth0"),
                )?;
                w.finish()?;
            }

            assert_eq!(
                read_ng_blocks(&path)?,
                vec![NgBlock::Idb {
                    name: Some("eth0".to_string()),
                    linktype: 1,
                }],
                "an empty export still names its capture source"
            );
            Ok(())
        }

        /// `--split filesize:N` with two interfaces: every rotated file must
        /// be self-contained — it re-opens with an SHB plus IDBs for ALL
        /// interfaces seen so far (same id order), and its EPBs reference
        /// the correct ids.
        #[test]
        fn split_rotation_reemits_shb_and_all_interface_idbs() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("rot.pcapng");
            {
                // ~800-byte cap: headers + first eth0 EPB stay well under it,
                // so both interfaces are registered before the first rotation.
                let mut w = PcapWriter::with_interface(
                    &path,
                    1,
                    Some(800),
                    None,
                    true,
                    PcapExportMode::Raw,
                    Some("eth0"),
                )?;
                for _ in 0..20 {
                    w.write(&pkt_on("eth0", 1, 200))?;
                    w.write(&pkt_on("eth1", 1, 200))?;
                }
                w.finish()?;
            }

            let rot = dir.path().join("rot_00001.pcapng");
            assert!(rot.exists(), "size cap must trigger rotation");
            let blocks = read_ng_blocks(&rot)?;
            assert_eq!(
                &blocks[..2],
                &[
                    NgBlock::Idb {
                        name: Some("eth0".to_string()),
                        linktype: 1,
                    },
                    NgBlock::Idb {
                        name: Some("eth1".to_string()),
                        linktype: 1,
                    },
                ],
                "rotated file re-emits IDBs for all seen interfaces before any EPB"
            );
            let epb_ids: Vec<_> = blocks
                .iter()
                .filter_map(|b| match b {
                    NgBlock::Epb { interface_id } => Some(*interface_id),
                    _ => None,
                })
                .collect();
            assert!(!epb_ids.is_empty(), "rotated file carries packets");
            assert!(
                epb_ids.contains(&1),
                "rotated file's eth1 EPBs reference id 1: {epb_ids:?}"
            );
            assert!(
                epb_ids.iter().all(|&id| id <= 1),
                "no EPB references an unknown interface: {epb_ids:?}"
            );
            Ok(())
        }

        /// pcapng size accounting must count the SHB + IDB header bytes
        /// (extending the record-framing fix): `bytes_written` equals the
        /// real on-disk file size both before and after rotation.
        #[test]
        fn pcapng_size_accounting_includes_shb_and_idb_bytes() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("acct.pcapng");
            let mut w = PcapWriter::with_interface(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::Raw,
                Some("eth0"),
            )?;
            // Registers eth1 → a second IDB in the first file.
            w.write(&pkt_on("eth1", 1, 40))?;
            let first_file_bytes = w.bytes_written();

            // rotate() drops (flushes) the first backend, so its on-disk
            // size is final and must equal the accounted bytes.
            w.rotate()?;
            assert_eq!(
                first_file_bytes,
                std::fs::metadata(&path)?.len(),
                "first file: bytes_written == on-disk size (SHB+IDBs+EPB)"
            );
            assert!(
                w.bytes_written() > 0,
                "after rotation the re-emitted SHB+IDB bytes count toward the cap"
            );

            w.write(&pkt_on("eth1", 1, 40))?;
            let rot_bytes = w.bytes_written();
            w.finish()?;
            let rot = dir.path().join("acct_00001.pcapng");
            assert_eq!(
                rot_bytes,
                std::fs::metadata(&rot)?.len(),
                "rotated file: bytes_written == on-disk size"
            );
            Ok(())
        }
    }

    // ── Bounded on-disk retention (`--split-keep`) ───────────────────────
    /// What is left on disk after rotation, when the operator asked for a
    /// ring buffer and — the half that matters more — when they did not.
    ///
    /// A capture is very often the only copy of the evidence, so these tests
    /// are written around the deletions that must NOT happen: no bound
    /// deletes nothing, a zero bound deletes nothing, a file this run did not
    /// create is never deleted however exactly its name matches the rotation
    /// pattern, and the file currently open is never deleted.
    mod retention {
        use super::*;
        use crate::capture::packet::Packet;

        /// A 50-byte packet whose every byte is `stamp`, so a file read back
        /// says which rotation wrote it.
        fn stamped(stamp: u8) -> Packet {
            Packet::new(chrono::Utc::now(), vec![stamp; 50], 50, 50, None, 1)
        }

        /// The stamp carried by the first packet of a classic-pcap file.
        ///
        /// Survivors are identified by their CONTENT rather than their name:
        /// a bound that kept the right number of files but the wrong ones
        /// would pass a count-only assertion.
        fn stamp_of(path: &Path) -> Result<u8, TestError> {
            let mut cap =
                pcap::Capture::from_file(path).map_err(|e| format!("reopen split file: {e:?}"))?;
            let pkt = cap
                .next_packet()
                .map_err(|e| format!("split file holds a packet: {e:?}"))?;
            Ok(pkt.data[0])
        }

        /// Every file name in `dir`, sorted — so a test can state the whole
        /// directory rather than probe one path at a time.
        fn on_disk(dir: &Path) -> Result<Vec<String>, TestError> {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .map_err(|e| format!("read temp dir: {e:?}"))?
                .map(|e| -> Result<String, TestError> {
                    Ok(e.map_err(|e| format!("dir entry: {e:?}"))?
                        .file_name()
                        .to_string_lossy()
                        .into_owned())
                })
                .collect::<Result<_, _>>()?;
            names.sort();
            Ok(names)
        }

        /// Write one stamped packet into the file that is open, then rotate,
        /// so `stamp` identifies the file the rotation just closed.
        fn write_then_rotate(w: &mut PcapWriter, stamp: u8) -> Result<(), TestError> {
            w.write(&stamped(stamp))
                .map_err(|e| format!("write: {e:?}"))?;
            w.rotate().map_err(|e| format!("rotate: {e:?}"))?;
            Ok(())
        }

        /// A bound of 2 across four files leaves exactly the newest two, and
        /// the survivors are identified by the packets inside them.
        #[test]
        fn keeping_the_last_two_leaves_the_two_newest_files() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("ring.pcap");

            let mut w = PcapWriter::new(&base, 1, None, None)?.keep_last_splits(Some(2));
            // Four files: ring.pcap(0), ring_00001(1), ring_00002(2), and the
            // open ring_00003(3) — two more than the bound.
            for stamp in 0..3u8 {
                write_then_rotate(&mut w, stamp)?;
            }
            w.write(&stamped(3)).map_err(|e| format!("write: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;

            assert_eq!(
                on_disk(dir.path())?,
                vec!["ring_00002.pcap", "ring_00003.pcap"],
                "a bound of 2 leaves the newest two files and nothing else"
            );
            assert_eq!(
                stamp_of(&dir.path().join("ring_00002.pcap"))?,
                2,
                "the older survivor holds the third rotation's packet"
            );
            assert_eq!(
                stamp_of(&dir.path().join("ring_00003.pcap"))?,
                3,
                "the newer survivor holds the packets written last"
            );
            assert_eq!(w.splits_deleted(), 2, "two files removed, and it says so");
            Ok(())
        }

        /// No bound deletes nothing. This is the safety property: a run that
        /// never asked for a ring buffer keeps every file it wrote.
        #[test]
        fn an_unset_bound_deletes_nothing() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("all.pcap");

            let mut w = PcapWriter::new(&base, 1, None, None)?;
            for stamp in 0..3u8 {
                write_then_rotate(&mut w, stamp)?;
            }
            w.write(&stamped(3)).map_err(|e| format!("write: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;

            assert_eq!(
                on_disk(dir.path())?,
                vec![
                    "all.pcap",
                    "all_00001.pcap",
                    "all_00002.pcap",
                    "all_00003.pcap"
                ],
                "with no --split-keep every split file survives"
            );
            assert_eq!(w.splits_deleted(), 0, "nothing was deleted");
            Ok(())
        }

        /// A bound of zero disables the bound rather than deleting everything.
        ///
        /// Zero reads as "keep nothing", and the file being written is one of
        /// the things it would name — so the only safe reading is the one the
        /// sibling capacity flags already use: 0 turns the cap off.
        #[test]
        fn a_zero_bound_deletes_nothing() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("zero.pcap");

            let mut w = PcapWriter::new(&base, 1, None, None)?.keep_last_splits(Some(0));
            for stamp in 0..2u8 {
                write_then_rotate(&mut w, stamp)?;
            }
            w.write(&stamped(2)).map_err(|e| format!("write: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;

            assert_eq!(
                on_disk(dir.path())?,
                vec!["zero.pcap", "zero_00001.pcap", "zero_00002.pcap"],
                "--split-keep 0 disables the bound; it does not delete the run"
            );
            assert_eq!(w.splits_deleted(), 0, "nothing was deleted");
            Ok(())
        }

        /// Files this run did not create are never deleted, however exactly
        /// their names match the rotation pattern.
        ///
        /// A killed run leaves its own `out_000NN.pcap` behind (see
        /// [`PcapWriter::keep_last_splits`]), and an operator's directory can
        /// hold anything. The bound deletes from a list of paths this writer
        /// created; it never enumerates the directory.
        #[test]
        fn files_this_run_did_not_create_are_never_deleted() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("ring.pcap");

            // Left behind by an earlier run that was killed, plus a file that
            // is simply the operator's. The sequence numbers are ones this run
            // will not reach, and they sit on BOTH sides of the run's own
            // names: an implementation that enumerated the directory and took
            // the first or the oldest match would reach `ring_00000.pcap`
            // before it reached anything this run wrote.
            for orphan in [
                "ring_00000.pcap",
                "ring_00007.pcap",
                "ring_00008.pcap",
                "evidence.pcap",
            ] {
                std::fs::write(dir.path().join(orphan), b"not ours")?;
            }

            let mut w = PcapWriter::new(&base, 1, None, None)?.keep_last_splits(Some(1));
            for stamp in 0..2u8 {
                write_then_rotate(&mut w, stamp)?;
            }
            w.write(&stamped(2)).map_err(|e| format!("write: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;

            assert_eq!(
                on_disk(dir.path())?,
                vec![
                    "evidence.pcap",
                    "ring_00000.pcap",
                    "ring_00002.pcap",
                    "ring_00007.pcap",
                    "ring_00008.pcap"
                ],
                "only this run's own older files go; the orphans and the \
                 operator's file stay"
            );
            assert_eq!(
                std::fs::read(dir.path().join("ring_00007.pcap"))?,
                b"not ours",
                "an adopted file would have been rewritten as well as deleted"
            );
            Ok(())
        }

        /// The tightest bound still never deletes the file being written: it
        /// survives with the packets that went into it after the last
        /// rotation.
        ///
        /// Unlinking an open file succeeds on Unix and loses every byte still
        /// buffered, so "the file exists" is not enough — the test reads the
        /// last packet back out of it.
        #[test]
        fn the_open_file_survives_the_tightest_bound() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("one.pcap");

            let mut w = PcapWriter::new(&base, 1, None, None)?.keep_last_splits(Some(1));
            for stamp in 0..3u8 {
                write_then_rotate(&mut w, stamp)?;
                let current = rotated_path(&base, u32::from(stamp) + 1);
                assert!(
                    current.exists(),
                    "the file just opened must still be there after the bound ran"
                );
            }
            w.write(&stamped(9)).map_err(|e| format!("write: {e:?}"))?;
            w.finish().map_err(|e| format!("finish: {e:?}"))?;

            let current = dir.path().join("one_00003.pcap");
            assert_eq!(
                on_disk(dir.path())?,
                vec!["one_00003.pcap"],
                "a bound of 1 keeps exactly the open file"
            );
            assert_eq!(
                stamp_of(&current)?,
                9,
                "the surviving file holds the packets written after the last rotation"
            );
            Ok(())
        }
    }
}

/// Tests for the hand-rolled `RawPcapWriter`: canonical header bytes,
/// round-trip fidelity, and non-silent write errors.
#[cfg(test)]
mod raw_pcap_writer_tests {
    use super::*;
    use crate::capture::packet::Packet;
    use crate::capture::pcap_reader::PcapReader;

    type TestError = Box<dyn std::error::Error>;

    /// Build an Ethernet packet with the given timestamp (`secs`/`usecs`),
    /// payload `data`, and original length `origlen`.
    fn pkt_at(secs: i64, usecs: u32, data: Vec<u8>, origlen: usize) -> Result<Packet, TestError> {
        let caplen = data.len();
        let ts = chrono::DateTime::from_timestamp(secs, usecs * 1000)
            .ok_or("the timestamp is in range")?;
        Ok(Packet::new(ts, data, caplen, origlen, None, 1))
    }

    /// The hand-rolled writer must emit the canonical little-endian classic
    /// pcap global header: magic d4c3b2a1, version 2.4, zone/sigfigs 0,
    /// snaplen 0xFFFF (matching the pcapng backend's convention), then the
    /// link type.
    #[test]
    fn raw_pcap_header_is_canonical_le() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hdr.pcap");
        {
            let mut w = RawPcapWriter::create(&path, 1, crate::new_file::CreateMode::Replace)?;
            w.out.flush_records()?;
        }
        let bytes = std::fs::read(&path)?;
        assert_eq!(bytes.len(), 24, "header only");
        assert_eq!(&bytes[0..4], &[0xd4, 0xc3, 0xb2, 0xa1], "LE usec magic");
        assert_eq!(&bytes[4..8], &[2, 0, 4, 0], "version 2.4");
        assert_eq!(&bytes[8..16], &[0u8; 8], "thiszone + sigfigs zero");
        assert_eq!(
            u32::from_le_bytes(bytes[16..20].try_into()?),
            0xFFFF,
            "snaplen"
        );
        assert_eq!(
            u32::from_le_bytes(bytes[20..24].try_into()?),
            1,
            "linktype ethernet"
        );
        Ok(())
    }

    /// Everything written through the plain-pcap PcapWriter (which the raw
    /// writer now backs) must round-trip byte-for-byte through PcapReader —
    /// including the adversarial shapes: an empty-payload packet, a
    /// truncated packet (origlen > caplen), and sub-second timestamps.
    #[test]
    fn plain_pcap_round_trips_edge_shapes() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("rt.pcap");

        let packets = vec![
            pkt_at(1_700_000_000, 0, vec![0xAA; 60], 60)?,
            pkt_at(1_700_000_001, 999_999, vec![], 0)?,
            pkt_at(1_700_000_002, 123_456, vec![0x55; 40], 1500)?, // truncated
            pkt_at(0, 1, vec![0x01], 1)?,                          // epoch + 1µs
        ];

        {
            let mut w = PcapWriter::new(&path, 1, None, None)?;
            for p in &packets {
                w.write(p)?;
            }
            w.finish()?;
        }

        let bytes = std::fs::read(&path)?;
        let rd: Vec<_> = PcapReader::new(&bytes)?.collect();
        assert_eq!(rd.len(), packets.len());
        for (got, want) in rd.iter().zip(&packets) {
            assert_eq!(&got.data[..], &want.data[..], "payload bytes");
            assert_eq!(got.orig_len as usize, want.origlen, "original length");
            assert_eq!(i64::from(got.timestamp_secs), want.timestamp.timestamp());
            assert_eq!(
                got.timestamp_usecs,
                want.timestamp.timestamp_subsec_micros(),
                "microsecond timestamp fidelity"
            );
        }
        Ok(())
    }

    /// Writes to a full device must surface an Err from the raw writer
    /// (libpcap's Savefile::write silently returned unit). Buffered records
    /// may succeed until the buffer spills; at the latest, flush must fail.
    #[cfg(target_os = "linux")]
    #[test]
    fn raw_writer_write_errors_are_not_silent() -> Result<(), TestError> {
        let mut w = RawPcapWriter::create(
            Path::new("/dev/full"),
            1,
            crate::new_file::CreateMode::Replace,
        )?;
        let mut result = Ok(());
        for _ in 0..10_000 {
            if let Err(e) = w.write_record(1, 0, 0xFFFF_usize, &[0u8; 4096][..]) {
                result = Err(e);
                break;
            }
        }
        if result.is_ok() {
            result = w.out.flush_records().map_err(Into::into);
        }
        assert!(result.is_err(), "write/flush to a full device must error");
        Ok(())
    }

    fn options(pcapng: bool, create: crate::new_file::CreateMode) -> PcapWriterOptions<'static> {
        PcapWriterOptions {
            max_file_bytes: None,
            max_file_duration: None,
            pcapng,
            export_mode: PcapExportMode::Raw,
            interface: None,
            provenance: None,
            create,
        }
    }

    // MCP-WRITE-TOCTOU: a writer opened for a path a remote caller named
    // must not follow a link or truncate a file that appeared at that name
    // after the caller's name check.

    #[cfg(unix)]
    #[test]
    fn a_new_only_writer_refuses_a_link_in_both_formats() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let victim = dir.path().join("victim");
            std::fs::write(&victim, b"keep")?;
            let link = dir.path().join("out.pcap");
            std::os::unix::fs::symlink(&victim, &link)?;
            let opened = PcapWriter::with_provenance(
                &link,
                1,
                options(pcapng, crate::new_file::CreateMode::NewOnly),
            );
            assert!(opened.is_err(), "pcapng={pcapng}: a link is refused");
            assert_eq!(std::fs::read(&victim)?, b"keep", "pcapng={pcapng}");
        }
        Ok(())
    }

    #[test]
    fn a_new_only_writer_refuses_an_existing_file_in_both_formats() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcap");
            std::fs::write(&path, b"the only copy")?;
            let opened = PcapWriter::with_provenance(
                &path,
                1,
                options(pcapng, crate::new_file::CreateMode::NewOnly),
            );
            assert!(
                opened.is_err(),
                "pcapng={pcapng}: an existing file is refused"
            );
            assert_eq!(std::fs::read(&path)?, b"the only copy", "pcapng={pcapng}");
        }
        Ok(())
    }

    /// Rotation opens each split file the way the first one was opened.
    #[test]
    fn a_new_only_writer_rotates_onto_new_files_only() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("out.pcap");
            let mut writer = PcapWriter::with_provenance(
                &base,
                1,
                options(pcapng, crate::new_file::CreateMode::NewOnly),
            )?;
            let next = rotated_path(&base, 1);
            std::fs::write(&next, b"the only copy")?;
            assert!(
                writer.rotate().is_err(),
                "pcapng={pcapng}: the split name is taken"
            );
            assert_eq!(std::fs::read(&next)?, b"the only copy", "pcapng={pcapng}");
        }
        Ok(())
    }

    /// The command line's `-O` keeps replacing the file the operator named.
    #[test]
    fn a_replace_writer_still_replaces_an_existing_file() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("out.pcap");
            std::fs::write(&path, b"old contents")?;
            let writer = PcapWriter::with_provenance(
                &path,
                1,
                options(pcapng, crate::new_file::CreateMode::Replace),
            )?;
            drop(writer);
            assert_ne!(std::fs::read(&path)?, b"old contents", "pcapng={pcapng}");
        }
        Ok(())
    }
}

/// FILE-1: `--autostop filesize` read the per-file counter, which rotation
/// resets, so with `--split` the stop never came. The run total
/// ([`PcapWriter::run_bytes_written`]) is what the stop reads now; these tests
/// hold that it counts every file the writer opened, the deleted ones
/// included, and nothing twice.
#[cfg(test)]
mod run_total_tests {
    use super::*;
    use crate::capture::packet::Packet;

    type TestError = Box<dyn std::error::Error>;

    /// A classic pcap record of a `len`-byte packet: 16 header bytes + data.
    fn record(len: usize) -> u64 {
        16 + len as u64
    }

    /// A `len`-byte packet filled with `byte`, stamped "now".
    fn pkt(byte: u8, len: usize) -> Packet {
        Packet::new(chrono::Utc::now(), vec![byte; len], len, len, None, 1)
    }

    /// A writer of either format with an optional size split.
    fn writer(path: &Path, pcapng: bool, split: Option<u64>) -> Result<PcapWriter, TestError> {
        Ok(PcapWriter::with_format(
            path,
            1,
            split,
            None,
            pcapng,
            PcapExportMode::Raw,
        )?)
    }

    /// The summed size of every regular file in `dir`, and how many there are.
    fn on_disk(dir: &Path) -> Result<(u64, u64), TestError> {
        let mut total = 0;
        let mut files = 0;
        for entry in std::fs::read_dir(dir)? {
            let meta = entry?.metadata()?;
            if meta.is_file() {
                total += meta.len();
                files += 1;
            }
        }
        Ok((total, files))
    }

    // ── SUCCESS ──────────────────────────────────────────────────────────

    /// Before any rotation the run total is the open file's counter.
    #[test]
    fn without_rotation_the_run_total_is_the_file_counter() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let mut w = writer(&dir.path().join("a.pcap"), pcapng, None)?;
            for i in 0..7u8 {
                w.write(&pkt(i, 60))?;
            }
            assert_eq!(
                w.run_bytes_written(),
                w.bytes_written(),
                "pcapng={pcapng}: one file, one count"
            );
        }
        Ok(())
    }

    /// One explicit rotation keeps the closed file's bytes in the run total
    /// while the file counter starts again.
    #[test]
    fn an_explicit_rotation_keeps_the_closed_file_in_the_total() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcap"), false, None)?;
        w.write(&pkt(0, 50))?;
        w.rotate()?;
        assert_eq!(w.bytes_written(), 0, "the new file counter starts at 0");
        assert_eq!(
            w.run_bytes_written(),
            record(50),
            "the closed file's record stays counted"
        );
        Ok(())
    }

    /// pcapng: the run total holds the first file and the new file's header.
    #[test]
    fn a_pcapng_rotation_counts_both_files() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcapng"), true, None)?;
        w.write(&pkt(0, 50))?;
        let first = w.bytes_written();
        w.rotate()?;
        let header = w.bytes_written();
        assert!(header > 0, "a pcapng file starts with its SHB and IDB");
        assert_eq!(
            w.run_bytes_written(),
            first + header,
            "the total is the closed file plus the new header"
        );
        Ok(())
    }

    /// Size-triggered rotations: the classic total is every record written.
    #[test]
    fn size_rotations_keep_every_record_in_the_total() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcap"), false, Some(80))?;
        for i in 0..9u8 {
            w.write(&pkt(i, 50))?;
        }
        assert!(
            dir.path().join("a_00003.pcap").exists(),
            "the 80-byte split rotated several times"
        );
        assert_eq!(w.run_bytes_written(), 9 * record(50), "nine records in all");
        Ok(())
    }

    /// pcapng counts headers too, so the total is the bytes on disk.
    #[test]
    fn a_split_pcapng_total_is_the_bytes_on_disk() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcapng"), true, Some(300))?;
        for i in 0..12u8 {
            w.write(&pkt(i, 90))?;
        }
        w.finish()?;
        let total = w.run_bytes_written();
        drop(w);
        let (disk, files) = on_disk(dir.path())?;
        assert!(files > 2, "the 300-byte split rotated: {files} files");
        assert_eq!(total, disk, "the run total is the size of every file");
        Ok(())
    }

    /// Classic pcap leaves each file's 24-byte global header uncounted, as
    /// `--split` always has; the total is the disk size less those headers.
    #[test]
    fn a_split_classic_total_is_the_disk_less_the_global_headers() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcap"), false, Some(200))?;
        for i in 0..10u8 {
            w.write(&pkt(i, 70))?;
        }
        w.finish()?;
        let total = w.run_bytes_written();
        drop(w);
        let (disk, files) = on_disk(dir.path())?;
        assert!(files > 2, "the 200-byte split rotated: {files} files");
        assert_eq!(total + 24 * files, disk, "records only, every file");
        Ok(())
    }

    /// Files the `--split-keep` bound deleted were still output of the run.
    #[test]
    fn deleted_split_files_stay_in_the_total() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcap"), false, Some(80))?.keep_last_splits(Some(1));
        for i in 0..8u8 {
            w.write(&pkt(i, 50))?;
        }
        assert!(w.splits_deleted > 0, "the bound of 1 deleted older files");
        assert_eq!(w.run_bytes_written(), 8 * record(50), "deleted files count");
        Ok(())
    }

    /// Several explicit rotations: the total is the sum of the counter each
    /// file had when it closed, plus the open one.
    #[test]
    fn the_total_is_the_sum_of_each_files_counter() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let mut w = writer(&dir.path().join("a.pcap"), pcapng, None)?;
            let mut closed = 0;
            for round in 0..5u8 {
                for i in 0..=round {
                    w.write(&pkt(i, 40 + usize::from(round)))?;
                }
                closed += w.bytes_written();
                w.rotate()?;
            }
            assert_eq!(
                w.run_bytes_written(),
                closed + w.bytes_written(),
                "pcapng={pcapng}"
            );
        }
        Ok(())
    }

    /// The total never goes down, across writes and rotations alike.
    #[test]
    fn the_total_never_decreases() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let mut w = writer(&dir.path().join("a.pcap"), pcapng, Some(150))?;
            let mut last = w.run_bytes_written();
            for i in 0..30u8 {
                w.write(&pkt(i, 33))?;
                let now = w.run_bytes_written();
                assert!(now > last, "pcapng={pcapng}: write {i} added bytes");
                last = now;
                if i % 7 == 0 {
                    w.rotate()?;
                    let after = w.run_bytes_written();
                    assert!(
                        after >= last,
                        "pcapng={pcapng}: rotation {i} kept the total"
                    );
                    last = after;
                }
            }
        }
        Ok(())
    }

    // ── EDGE ─────────────────────────────────────────────────────────────

    /// A fresh classic writer has written no counted bytes.
    #[test]
    fn a_fresh_classic_writer_totals_zero() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let w = writer(&dir.path().join("a.pcap"), false, None)?;
        assert_eq!(w.run_bytes_written(), 0, "the global header is not counted");
        Ok(())
    }

    /// A fresh pcapng writer already counts its section header.
    #[test]
    fn a_fresh_pcapng_writer_counts_its_header() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let w = writer(&dir.path().join("a.pcapng"), true, None)?;
        assert!(w.run_bytes_written() > 0, "the SHB is counted");
        assert_eq!(w.run_bytes_written(), w.bytes_written(), "one file so far");
        Ok(())
    }

    /// Rotating an empty classic file adds nothing to the total.
    #[test]
    fn rotating_an_empty_classic_file_adds_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcap"), false, None)?;
        w.write(&pkt(1, 20))?;
        w.rotate()?;
        w.rotate()?;
        w.rotate()?;
        assert_eq!(w.run_bytes_written(), record(20), "empty files add 0");
        Ok(())
    }

    /// A pcapng rotation before the first packet writes the closing file's
    /// IDB; those bytes belong to the run too.
    #[test]
    fn a_pcapng_rotation_before_any_packet_counts_the_idb() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcapng"), true, None)?;
        w.rotate()?;
        w.finish()?;
        let total = w.run_bytes_written();
        drop(w);
        let (disk, files) = on_disk(dir.path())?;
        assert_eq!(files, 2, "the first file and its rotation");
        assert_eq!(
            total, disk,
            "SHB, the IDB the rotation added and the new header"
        );
        Ok(())
    }

    /// A zero-length packet still writes a 16-byte record, in every file.
    #[test]
    fn zero_length_packets_count_their_record_headers() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("a.pcap"), false, Some(16))?;
        for _ in 0..5 {
            w.write(&pkt(0, 0))?;
        }
        assert_eq!(w.run_bytes_written(), 5 * record(0), "five bare records");
        Ok(())
    }

    /// A bound of exactly one keeps one file on disk and the whole run in
    /// the total, which is then more than what the disk holds.
    #[test]
    fn with_one_file_kept_the_total_exceeds_the_disk() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w =
            writer(&dir.path().join("a.pcapng"), true, Some(200))?.keep_last_splits(Some(1));
        for i in 0..20u8 {
            w.write(&pkt(i, 80))?;
        }
        w.finish()?;
        let total = w.run_bytes_written();
        drop(w);
        let (disk, files) = on_disk(dir.path())?;
        assert_eq!(files, 1, "the bound keeps one file");
        assert!(
            total > disk,
            "the total {total} counts deleted files, disk {disk}"
        );
        Ok(())
    }

    // ── FAILURE ──────────────────────────────────────────────────────────

    /// A rotation that cannot create its file leaves the total as it was:
    /// the old file stays open and is not counted twice.
    #[test]
    fn a_failed_rotation_leaves_the_total_unchanged() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let base = dir.path().join("a.pcap");
            let mut w = writer(&base, pcapng, None)?;
            w.write(&pkt(3, 50))?;
            let before = w.run_bytes_written();
            std::fs::create_dir(rotated_path(&base, 1))?;
            assert!(
                w.rotate().is_err(),
                "pcapng={pcapng}: the split name is a directory"
            );
            assert_eq!(
                w.run_bytes_written(),
                before,
                "pcapng={pcapng}: nothing new was written"
            );
            w.write(&pkt(4, 50))?;
            assert_eq!(
                w.run_bytes_written(),
                w.bytes_written(),
                "pcapng={pcapng}: still one file's worth, counted once"
            );
        }
        Ok(())
    }

    /// A write that fails (a full disk, /dev/full) adds nothing to the
    /// total: it counts the writes that succeeded and no others.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_write_adds_nothing() -> Result<(), TestError> {
        let mut w = writer(Path::new("/dev/full"), false, None)?;
        let mut accepted = 0u64;
        let mut failed = false;
        // The buffer holds well under 100 000 records of 1 000 bytes.
        for _ in 0..100_000 {
            if w.write(&pkt(9, 1000)).is_err() {
                failed = true;
                break;
            }
            accepted += 1;
        }
        assert!(failed, "a write to /dev/full fails once the buffer fills");
        assert_eq!(
            w.run_bytes_written(),
            accepted * record(1000),
            "only the {accepted} accepted writes count"
        );
        Ok(())
    }
}

/// Name Resolution Blocks and Decryption Secrets Blocks are bytes in the
/// file like any other block, so the counter `--split` and
/// `--autostop filesize:` read must count them. Every check compares the
/// counter with the size the file has on disk, because that size is what
/// the operator's limit is about.
#[cfg(test)]
mod name_and_key_block_count_tests {
    use super::*;
    use crate::capture::packet::Packet;
    use std::net::IpAddr;

    type TestError = Box<dyn std::error::Error>;

    /// A `len`-byte Ethernet packet filled with `byte`, stamped "now".
    fn pkt(byte: u8, len: usize) -> Packet {
        Packet::new(chrono::Utc::now(), vec![byte; len], len, len, None, 1)
    }

    /// A writer of either format with an optional size split.
    fn writer(
        path: &Path,
        pcapng: bool,
        split: Option<u64>,
        mode: PcapExportMode,
    ) -> Result<PcapWriter, TestError> {
        Ok(PcapWriter::with_format(path, 1, split, None, pcapng, mode)?)
    }

    /// Two NRB records: an IPv4 address with one name and an IPv6 address
    /// with two (RFC 5737 and RFC 3849 addresses).
    fn entries() -> Result<Vec<(IpAddr, Vec<String>)>, TestError> {
        Ok(vec![
            ("192.0.2.10".parse()?, vec!["sbc-edge".to_string()]),
            (
                "2001:db8::1".parse()?,
                vec!["core6".to_string(), "core6.example.com".to_string()],
            ),
        ])
    }

    /// Key-log bytes of length `len`, minted at run time (the content is
    /// never read back; only its length matters to the count).
    fn secrets(len: usize) -> Vec<u8> {
        crate::test_material::bytes_for("dsb-count", len)
    }

    /// The size of `path` on disk.
    fn disk_len(path: &Path) -> Result<u64, TestError> {
        Ok(std::fs::metadata(path)?.len())
    }

    // ── SUCCESS ──────────────────────────────────────────────────────────

    /// An NRB adds its whole block to the counter.
    #[test]
    fn a_name_resolution_block_is_counted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("names.pcapng");
        let mut w = writer(&path, true, None, PcapExportMode::Raw)?;
        let before = w.bytes_written();
        w.write_name_resolution_block(&entries()?)?;
        assert!(
            w.bytes_written() > before,
            "the NRB must raise the counter from {before}"
        );
        w.finish()?;
        assert_eq!(
            w.bytes_written(),
            disk_len(&path)?,
            "counter == on-disk size of SHB + NRB + IDB"
        );
        Ok(())
    }

    /// A DSB written directly adds its whole block to the counter.
    #[test]
    fn a_decryption_secrets_block_is_counted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("keys.pcapng");
        let mut w = writer(&path, true, None, PcapExportMode::Raw)?;
        let before = w.bytes_written();
        w.write_dsb(&secrets(64))?;
        assert!(
            w.bytes_written() > before,
            "the DSB must raise the counter from {before}"
        );
        w.finish()?;
        assert_eq!(
            w.bytes_written(),
            disk_len(&path)?,
            "counter == on-disk size of SHB + DSB + IDB"
        );
        Ok(())
    }

    /// The DSB written from a key-log file (the path the capture takes)
    /// is counted too.
    #[test]
    fn a_dsb_from_a_keylog_file_is_counted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("keys.pcapng");
        let keylog = dir.path().join("keys.txt");
        std::fs::write(&keylog, secrets(90))?;
        let mut w = writer(&path, true, None, PcapExportMode::EncryptedWithDsb)?;
        w.maybe_write_keylog_dsb(&keylog)?;
        w.write(&pkt(1, 60))?;
        w.finish()?;
        assert_eq!(
            w.bytes_written(),
            disk_len(&path)?,
            "counter == on-disk size with the key-log DSB"
        );
        Ok(())
    }

    /// Names, keys and packets together: the counter is the file size.
    #[test]
    fn names_keys_and_packets_together_are_the_file_size() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("all.pcapng");
        let mut w = writer(&path, true, None, PcapExportMode::Raw)?;
        w.write_dsb(&secrets(48))?;
        w.write_name_resolution_block(&entries()?)?;
        for i in 0..5u8 {
            w.write(&pkt(i, 70))?;
        }
        w.finish()?;
        assert_eq!(
            w.bytes_written(),
            disk_len(&path)?,
            "counter == on-disk size of every block"
        );
        Ok(())
    }

    /// The run total `--autostop filesize:` reads holds the blocks too.
    #[test]
    fn the_run_total_holds_name_and_key_blocks() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("run.pcapng");
        let mut w = writer(&path, true, None, PcapExportMode::Raw)?;
        w.write_name_resolution_block(&entries()?)?;
        w.write_dsb(&secrets(32))?;
        w.write(&pkt(2, 40))?;
        w.finish()?;
        assert_eq!(
            w.run_bytes_written(),
            disk_len(&path)?,
            "run total == on-disk size with NRB and DSB"
        );
        Ok(())
    }

    /// Two NRBs in one file (names learned late) are both counted.
    #[test]
    fn each_of_several_name_blocks_is_counted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("two.pcapng");
        let mut w = writer(&path, true, None, PcapExportMode::Raw)?;
        let early: IpAddr = "192.0.2.1".parse()?;
        let late: IpAddr = "198.51.100.7".parse()?;
        w.write_name_resolution_block(&[(early, vec!["early".to_string()])])?;
        let after_one = w.bytes_written();
        w.write_name_resolution_block(&[(late, vec!["late".to_string()])])?;
        assert!(
            w.bytes_written() > after_one,
            "the second NRB must raise the counter from {after_one}"
        );
        w.finish()?;
        assert_eq!(
            w.bytes_written(),
            disk_len(&path)?,
            "counter == on-disk size with two NRBs"
        );
        Ok(())
    }

    // ── EDGE ─────────────────────────────────────────────────────────────

    /// Every padding length of the DSB body (0 to 3 bytes) is counted as
    /// written: the block length includes the padding.
    #[test]
    fn every_dsb_padding_length_is_counted() -> Result<(), TestError> {
        for len in 1..=8usize {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("pad.pcapng");
            let mut w = writer(&path, true, None, PcapExportMode::Raw)?;
            w.write_dsb(&secrets(len))?;
            w.finish()?;
            assert_eq!(
                w.bytes_written(),
                disk_len(&path)?,
                "{len} key-log bytes: counter == on-disk size"
            );
        }
        Ok(())
    }

    /// A size split sees the blocks: a cap the header alone stays under,
    /// but header + NRB + DSB reaches, sends the next packet to a new file.
    #[test]
    fn a_split_cap_reached_by_name_and_key_blocks_rotates() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cap.pcapng");
        // Measure the header with an unbounded writer of the same shape.
        let header = writer(
            &dir.path().join("probe.pcapng"),
            true,
            None,
            PcapExportMode::Raw,
        )?
        .bytes_written();
        std::fs::remove_file(dir.path().join("probe.pcapng"))?;
        let mut w = writer(&path, true, Some(header + 1), PcapExportMode::Raw)?;
        w.write_name_resolution_block(&entries()?)?;
        w.write_dsb(&secrets(40))?;
        w.write(&pkt(3, 60))?;
        w.finish()?;
        assert!(
            dir.path().join("cap_00001.pcapng").exists(),
            "a cap of {} bytes was passed by the NRB and DSB, so the packet \
             must go to the next file",
            header + 1
        );
        Ok(())
    }

    /// After a rotation the DSB is written again into the new file, and the
    /// new file's counter holds it.
    #[test]
    fn a_dsb_written_after_rotation_is_counted_in_the_new_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("rot.pcapng");
        let keylog = dir.path().join("keys.txt");
        std::fs::write(&keylog, secrets(70))?;
        let mut w = writer(&path, true, None, PcapExportMode::EncryptedWithDsb)?;
        w.maybe_write_keylog_dsb(&keylog)?;
        w.write(&pkt(4, 50))?;
        w.rotate()?;
        w.maybe_write_keylog_dsb(&keylog)?;
        w.write(&pkt(5, 50))?;
        w.finish()?;
        assert_eq!(
            w.bytes_written(),
            disk_len(&dir.path().join("rot_00001.pcapng"))?,
            "second file: counter == on-disk size with its DSB"
        );
        assert_eq!(
            w.run_bytes_written(),
            disk_len(&path)? + disk_len(&dir.path().join("rot_00001.pcapng"))?,
            "run total == both files, each with its DSB"
        );
        Ok(())
    }

    /// An empty NRB request writes nothing and counts nothing.
    #[test]
    fn an_empty_name_list_counts_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(
            &dir.path().join("e.pcapng"),
            true,
            None,
            PcapExportMode::Raw,
        )?;
        let before = w.bytes_written();
        w.write_name_resolution_block(&[])?;
        assert_eq!(w.bytes_written(), before, "no NRB, no bytes");
        Ok(())
    }

    // ── FAILURE ──────────────────────────────────────────────────────────

    /// Classic pcap cannot carry either block: both are skipped and the
    /// counter does not move.
    #[test]
    fn classic_pcap_skips_both_blocks_and_counts_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(&dir.path().join("p.pcap"), false, None, PcapExportMode::Raw)?;
        let before = w.bytes_written();
        w.write_name_resolution_block(&entries()?)?;
        w.write_dsb(&secrets(16))?;
        assert_eq!(
            w.bytes_written(),
            before,
            "skipped blocks must not be counted"
        );
        Ok(())
    }

    /// A key-log file that cannot be read writes no DSB and counts nothing.
    #[test]
    fn an_unreadable_keylog_counts_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut w = writer(
            &dir.path().join("k.pcapng"),
            true,
            None,
            PcapExportMode::EncryptedWithDsb,
        )?;
        let before = w.bytes_written();
        w.maybe_write_keylog_dsb(&dir.path().join("missing.txt"))?;
        assert_eq!(w.bytes_written(), before, "no DSB, no bytes");
        Ok(())
    }

    /// Blocks that fail to write (a full disk, /dev/full) add nothing: the
    /// counter holds only the NRBs that were accepted.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_name_block_write_adds_nothing() -> Result<(), TestError> {
        // The NRB size, measured on a real file.
        let dir = tempfile::tempdir()?;
        let mut probe = writer(
            &dir.path().join("m.pcapng"),
            true,
            None,
            PcapExportMode::Raw,
        )?;
        let header = probe.bytes_written();
        probe.write_name_resolution_block(&entries()?)?;
        let nrb = probe.bytes_written() - header;
        assert!(nrb > 0, "the probe NRB must be counted");
        drop(probe);

        let mut w = writer(Path::new("/dev/full"), true, None, PcapExportMode::Raw)?;
        let start = w.bytes_written();
        let mut accepted = 0u64;
        let mut failed = false;
        // The buffer holds well under 100 000 NRBs.
        for _ in 0..100_000 {
            if w.write_name_resolution_block(&entries()?).is_err() {
                failed = true;
                break;
            }
            accepted += 1;
        }
        assert!(
            failed,
            "an NRB write to /dev/full fails once the buffer fills"
        );
        assert_eq!(
            w.bytes_written(),
            start + accepted * nrb,
            "only the {accepted} accepted NRBs count"
        );
        Ok(())
    }
}

/// A file somebody reads while it grows, and the packets a writer owes it.
#[cfg(test)]
mod growing_file_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn pkt(len: usize) -> Packet {
        Packet::new(chrono::Utc::now(), vec![7; len], len, len, None, 1)
    }

    fn writer(path: &Path, pcapng: bool, split: Option<Duration>) -> Result<PcapWriter> {
        PcapWriter::with_format(path, 1, None, split, pcapng, PcapExportMode::Raw)
    }

    /// How many packets the file at `path` holds; an error when it does not
    /// end where a record ends.
    fn whole_packets(path: &Path, pcapng: bool) -> Result<usize, TestError> {
        let bytes = std::fs::read(path)?;
        let len = |at: usize| -> Option<usize> {
            Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
        };
        let (mut at, mut packets) = (if pcapng { 0 } else { 24 }, 0);
        while at < bytes.len() {
            if pcapng {
                packets += usize::from(bytes[at] == 6);
                at += len(at + 4).ok_or("cut in a block header")?;
            } else {
                packets += 1;
                at += 16 + len(at + 8).ok_or("cut in a record header")?;
            }
        }
        if at == bytes.len() {
            Ok(packets)
        } else {
            Err(format!("cut {} bytes into a record", at - bytes.len()).into())
        }
    }

    /// However full the buffer gets, the file ends at a record after every
    /// write. Record sizes that divide nothing, so a spill at a fixed size
    /// would cut one.
    #[test]
    fn the_file_always_ends_at_a_record() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("a");
            let mut w = writer(&path, pcapng, None)?;
            let mut seen = 0;
            for n in 0..4_000 {
                w.write(&pkt(101 + n % 997))?;
                if n % 16 == 0 && std::fs::metadata(&path)?.len() > 0 {
                    let now = whole_packets(&path, pcapng)
                        .map_err(|e| format!("pcapng={pcapng}, packet {n}: {e}"))?;
                    assert!(now >= seen, "the file shrank");
                    seen = now;
                }
            }
            assert!(seen > 0, "the buffer spilled at least once");
            w.finish()?;
            assert_eq!(whole_packets(&path, pcapng)?, 4_000, "every packet");
            assert_eq!(
                (w.packets_written(), w.packets_lost()),
                (4_000, 0),
                "counted"
            );
        }
        Ok(())
    }

    /// The first packet is flushed the first time the queue is empty, the next
    /// one within the interval, and a quiet link flushes whatever is left.
    #[test]
    fn an_empty_queue_flushes_when_due_and_a_quiet_link_at_once() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a.pcap");
        let mut w = writer(&path, false, None)?;
        w.write(&pkt(50))?;
        assert_eq!(std::fs::metadata(&path)?.len(), 0, "still buffered");
        w.flush_when_due()?;
        assert_eq!(whole_packets(&path, false)?, 1, "the first is due at once");
        w.flushed_at = Some(Instant::now() + Duration::from_secs(3600));
        w.write(&pkt(50))?;
        w.flush_when_due()?;
        assert_eq!(whole_packets(&path, false)?, 1, "flushed just now");
        assert_eq!(
            (w.packets_written(), w.packets_lost()),
            (1, 1),
            "one buffered"
        );
        w.on_quiet_link()?;
        assert_eq!(whole_packets(&path, false)?, 2, "quiet flushes");
        assert_eq!(
            (w.packets_written(), w.packets_lost()),
            (2, 0),
            "none buffered"
        );
        Ok(())
    }

    #[test]
    fn a_packet_buffered_file_holds_each_packet_as_it_is_written() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("a");
            let mut w = writer(&path, pcapng, None)?.packet_buffered(true);
            for n in 1..=5 {
                w.write(&pkt(50))?;
                assert_eq!(whole_packets(&path, pcapng)?, n, "pcapng={pcapng}");
            }
        }
        Ok(())
    }

    /// The finished file is whole before the next one exists, and the next one
    /// is a valid capture from the start.
    #[test]
    fn a_rotation_leaves_two_whole_files() -> Result<(), TestError> {
        for pcapng in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("a.cap");
            let mut w = writer(&path, pcapng, None)?;
            for _ in 0..3 {
                w.write(&pkt(50))?;
            }
            w.rotate()?;
            let next = rotated_path(&path, 1);
            assert_eq!(whole_packets(&path, pcapng)?, 3, "the finished file");
            assert!(std::fs::metadata(&next)?.len() >= 24, "no header yet");
            assert_eq!(whole_packets(&next, pcapng)?, 0, "the new file");
        }
        Ok(())
    }

    /// `--split duration` needs a packet in the file, and counts from it.
    #[test]
    fn a_split_by_time_leaves_an_empty_file_alone() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a.pcap");
        let mut w = writer(&path, false, Some(Duration::from_millis(30)))?;
        std::thread::sleep(Duration::from_millis(40));
        w.on_quiet_link()?;
        assert!(!rotated_path(&path, 1).exists(), "nothing to split off");
        w.write(&pkt(50))?;
        assert!(!rotated_path(&path, 1).exists(), "its time starts now");
        std::thread::sleep(Duration::from_millis(40));
        w.on_quiet_link()?;
        assert_eq!(whole_packets(&path, false)?, 1, "the finished file");
        assert!(rotated_path(&path, 1).exists(), "its time was up");
        std::thread::sleep(Duration::from_millis(40));
        w.on_quiet_link()?;
        assert!(!rotated_path(&path, 2).exists(), "the new one is empty");
        Ok(())
    }

    /// A full device takes nothing, and every packet given to the writer is
    /// counted as lost, whether its write or a later flush failed.
    #[cfg(target_os = "linux")]
    #[test]
    fn packets_a_full_device_refuses_are_counted() -> Result<(), TestError> {
        let mut w = writer(Path::new("/dev/full"), false, None)?;
        for _ in 0..5 {
            w.write(&pkt(50))?;
        }
        assert!(w.on_quiet_link().is_err(), "the flush fails");
        assert!(w.finish().is_err(), "and fails again at the end");
        assert_eq!((w.packets_written(), w.packets_lost()), (0, 5), "all lost");
        Ok(())
    }

    /// A write that fails part way is taken out of the file again, and the
    /// records are still there for the next try.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_partial_write_leaves_the_file_at_a_record() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("a");
        let mut f = RecordFile::new(std::fs::File::create(&path)?);
        f.buf = vec![1; 100];
        f.flush_records()?;
        // What a failed write left behind, as `flush_records` finds it.
        std::io::Write::write_all(&mut f.file, &[2; 30])?;
        f.take_back()?;
        assert_eq!(std::fs::read(&path)?, vec![1; 100], "the half is gone");
        f.buf = vec![3; 10];
        f.flush_records()?;
        assert_eq!(std::fs::read(&path)?.len(), 110, "no gap");
        assert!(std::fs::read(&path)?.ends_with(&[3; 10]), "the next record");
        Ok(())
    }
}
