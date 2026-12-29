// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Read metadata blocks from a pcapng file so embedded names and TLS keys
//! travel with the capture.
//!
//! - **Name Resolution Block (NRB):** IP → name records, fed back into the
//!   resolver as a low-priority `file` source.
//! - **Decryption Secrets Block (DSB):** TLS Key Log secrets, fed to the TLS
//!   decryptor so a self-contained capture "just decrypts" (like Wireshark).
//!
//! Reading is defensive: a non-pcapng file (e.g. legacy pcap) or one with no
//! such blocks yields empty metadata, and unknown/garbage blocks are skipped
//! rather than fatal.

use std::net::IpAddr;
use std::path::Path;

/// Shipped cap on a file sipnab slurps entirely into memory for metadata
/// extraction or secret stripping. Generous enough for real captures while
/// preventing a hostile multi-GB "pcapng" from OOMing the process
/// (`strip_secrets` holds roughly 2× the input). Streaming would lift this;
/// until then, fail loudly.
///
/// `tcpdump -C` and `dumpcap -b` rings do exceed it on a host with the RAM to
/// spare, so it is a setting: `--max-metadata-file-bytes` or
/// `[limits] max_metadata_file_bytes`. **What raising it exposes:** this is a
/// memory-exhaustion guard on untrusted input, and the file is read whole
/// before anything in it is parsed. Raising it to N lets one capture claim N
/// bytes of this host's RAM — roughly 2N while `--strip-secrets` writes its
/// copy — on nothing but a file size, from a file that need not be a valid
/// pcapng at all. Raise it for captures you produced; leave it where it is for
/// captures someone sent you.
pub const DEFAULT_MAX_METADATA_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

/// The ceiling this process declared, in bytes.
///
/// Process-global and written once at startup, like
/// [`crate::sip::parser::set_parser_limits`] and for the same reason: the
/// readers are free functions reached from the TUI's file-open controller, the
/// decryptor and `--strip-secrets`, none of which is handed a config.
static MAX_METADATA_FILE_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_MAX_METADATA_FILE_BYTES);

/// Bytes of pcapng this process will read into memory at once.
#[must_use]
pub fn max_metadata_file_bytes() -> u64 {
    MAX_METADATA_FILE_BYTES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Declare the in-memory pcapng ceiling for this process. Call once, at
/// startup.
///
/// # Arguments
///
/// * `bytes` — the ceiling. `0` is treated as the shipped default; the
///   operator-facing `0` is refused earlier, by
///   `crate::config::LimitsConfig::validate`.
///
/// # Side effects
///
/// Stores `bytes` into a process-wide atomic (relaxed ordering), raising or
/// lowering the guard for every later read in this process.
pub fn set_max_metadata_file_bytes(bytes: u64) {
    MAX_METADATA_FILE_BYTES.store(
        if bytes == 0 {
            DEFAULT_MAX_METADATA_FILE_BYTES
        } else {
            bytes
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Reject a file larger than `max` before we read it into memory.
fn ensure_within_size_cap(len: u64, max: u64) -> std::io::Result<()> {
    if len > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "pcapng too large to process in memory: {len} bytes (cap {max}); \
                 raise --max-metadata-file-bytes or [limits] \
                 max_metadata_file_bytes for a capture you trust"
            ),
        ));
    }
    Ok(())
}

/// Metadata extracted from a pcapng file's non-packet blocks.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PcapngMetadata {
    /// IP → name pairs from Name Resolution Blocks.
    pub names: Vec<(IpAddr, String)>,
    /// TLS Key Log lines from Decryption Secrets Blocks.
    pub tls_secrets: Vec<String>,
    /// How many Decryption Secrets Blocks were read into `tls_secrets`.
    ///
    /// Counted where each block is read, not taken from `tls_secrets.len()`,
    /// so a caller that only reports how many key logs a file carries never
    /// touches the key material. CodeQL's `rust/cleartext-logging` follows a
    /// value out of any field named for secrets, `.len()` included, and flagged
    /// the TUI's load message for printing that count.
    pub key_log_blocks: usize,
    /// Name-resolution or secrets blocks whose frame was sound but whose
    /// contents could not be decoded, and were skipped.
    pub malformed_blocks: usize,
    /// Byte offset of a block whose length could not be trusted, where reading
    /// had to stop: nothing after it was read.
    pub stopped_at: Option<usize>,
}

/// Read NRB names and DSB TLS secrets from the pcapng file at `path`.
///
/// # Arguments
///
/// * `path` - the capture file (plain or gzip-compressed pcapng).
///
/// # Returns
///
/// The extracted metadata. Non-pcapng input, a corrupt gzip stream, or a
/// capture with no NRB/DSB blocks all yield empty metadata, not an error. A
/// name or secrets block whose contents are malformed is skipped and counted in
/// [`PcapngMetadata::malformed_blocks`]; a block whose length cannot be trusted
/// ends the walk, recorded in [`PcapngMetadata::stopped_at`]. Both are logged.
///
/// # Errors
///
/// Only filesystem failures (missing file, unreadable metadata) and a file
/// exceeding the in-memory size cap are errors.
///
/// # Side effects
///
/// Reads the whole file into memory (bounded by [`max_metadata_file_bytes`]).
///
/// A path [`read_before_confinement`] read is answered from that read, error
/// included, and not opened again.
pub fn read_pcapng_metadata(path: &Path) -> std::io::Result<PcapngMetadata> {
    if let Some(advance) = read_in_advance(path) {
        return match advance {
            Advance::Read(meta) => Ok(meta),
            Advance::Failed { kind, text } => Err(std::io::Error::new(kind, text)),
        };
    }
    read_from_disk(path)
}

/// What [`read_before_confinement`] found for one path.
#[derive(Debug, Clone)]
enum Advance {
    /// The metadata read.
    Read(PcapngMetadata),
    /// The read failed: the error's kind and text, which an `io::Error`
    /// cannot be cloned to keep.
    Failed {
        /// The error's kind.
        kind: std::io::ErrorKind,
        /// The error's text.
        text: String,
    },
}

/// The metadata of the files this process read before it confined itself,
/// by the path each was named with.
///
/// Extended by [`read_before_confinement`] rather than set once, as
/// `crate::secret_files` is: a run reads once, and tests in one binary each
/// read their own uniquely named files.
static READ_BEFORE: std::sync::OnceLock<
    parking_lot::Mutex<std::collections::HashMap<std::path::PathBuf, Advance>>,
> = std::sync::OnceLock::new();

/// The advance read of `path`, if there was one.
fn read_in_advance(path: &Path) -> Option<Advance> {
    READ_BEFORE.get()?.lock().get(path).cloned()
}

/// Read the metadata of every file in `paths` now, and answer
/// [`read_pcapng_metadata`] for those paths from this read from then on.
///
/// A root run reads the pcapng metadata of its input, the TLS secrets
/// embedded in it among it, after it has dropped privileges or chrooted. A
/// capture only root may read, or whose path the new root does not hold,
/// then yields nothing, and its secrets were lost without a word. Called
/// before the chroot and the drop, this reads them while the run still can.
/// A read that fails is kept as its error, so a reader asking later is told
/// what the read made before the drop found.
///
/// # Side effects
///
/// Reads each file (as [`read_pcapng_metadata`] does) and keeps what it
/// found, the embedded TLS secrets included, for the life of the process.
pub fn read_before_confinement(paths: &[std::path::PathBuf]) {
    let read: Vec<(std::path::PathBuf, Advance)> = paths
        .iter()
        .map(|path| {
            let advance = match read_from_disk(path) {
                Ok(meta) => Advance::Read(meta),
                Err(e) => Advance::Failed {
                    kind: e.kind(),
                    text: e.to_string(),
                },
            };
            (path.clone(), advance)
        })
        .collect();
    READ_BEFORE
        .get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .extend(read);
}

/// [`read_before_confinement`] through descriptors: the metadata of each file
/// of `paths` read through its open result in `files` (same order), for a run
/// that judges its set after it confined itself, as the user it dropped to.
/// An open that failed is kept as its error.
///
/// # Side effects
///
/// As [`read_before_confinement`].
pub fn read_opened_before_use(
    paths: &[std::path::PathBuf],
    files: &[std::io::Result<std::fs::File>],
) {
    let read: Vec<(std::path::PathBuf, Advance)> = paths
        .iter()
        .zip(files)
        .map(|(path, file)| {
            let advance = match file.as_ref().map_err(clone_error).and_then(|file| {
                crate::capture::file::rewound(file).and_then(|f| read_from(path, f))
            }) {
                Ok(meta) => Advance::Read(meta),
                Err(e) => Advance::Failed {
                    kind: e.kind(),
                    text: e.to_string(),
                },
            };
            (path.clone(), advance)
        })
        .collect();
    READ_BEFORE
        .get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .extend(read);
}

/// An error of the same kind and text as `e`.
fn clone_error(e: &std::io::Error) -> std::io::Error {
    std::io::Error::new(e.kind(), e.to_string())
}

/// [`read_pcapng_metadata`] from the file on disk.
fn read_from_disk(path: &Path) -> std::io::Result<PcapngMetadata> {
    read_from(path, std::fs::File::open(path)?)
}

/// [`read_pcapng_metadata`] from `file`, read from where it stands, for the
/// capture `path` names.
fn read_from(path: &Path, file: std::fs::File) -> std::io::Result<PcapngMetadata> {
    let len = file.metadata()?.len();
    read_from_reader(path, len, file)
}

/// [`read_from`] over any reader: `len` is the length of the file `reader`
/// reads, which the size cap is checked against before anything is read.
fn read_from_reader(
    path: &Path,
    len: u64,
    reader: impl std::io::Read,
) -> std::io::Result<PcapngMetadata> {
    use std::io::Read as _;
    let mut meta = PcapngMetadata::default();
    ensure_within_size_cap(len, max_metadata_file_bytes())?;
    let mut reader = reader.take(max_metadata_file_bytes());
    let mut bytes = Vec::new();
    // The first four bytes say whether the file can hold metadata at all.
    // Only a pcapng (its Section Header Block) or a gzip stream (which may
    // inflate to one) can; anything else, a classic pcap above all, gives
    // empty metadata below whatever follows, so it is not read further.
    (&mut reader).take(4).read_to_end(&mut bytes)?;
    if !may_hold_metadata(&bytes) {
        return Ok(meta);
    }
    reader.read_to_end(&mut bytes)?;
    // The file-open path hands us the ORIGINAL file, which may be
    // gzip-compressed (the packet loader gunzips separately); inflate so
    // embedded names/secrets survive compression. A corrupt gzip stream is
    // not fatal here — it simply carries no readable metadata.
    let bytes = match crate::capture::pcap_reader::decompress_capture(&bytes) {
        Ok(inflated) => inflated,
        Err(_) => return Ok(meta),
    };
    // A non-pcapng file (e.g. legacy pcap) simply carries no metadata blocks.
    let Ok(frames) = BlockFrames::new(&bytes) else {
        return Ok(meta);
    };
    meta.collect_blocks(frames);
    meta.warn_about_unread_blocks(path);
    Ok(meta)
}

/// Whether a file whose first (at most four) bytes are `head` can hold
/// pcapng metadata: it starts with the gzip magic, or with a Section Header
/// Block. Every other file gives empty metadata, whatever else it holds:
/// [`decompress_capture`](crate::capture::pcap_reader::decompress_capture)
/// passes it through unchanged and [`BlockFrames::new`] refuses it.
fn may_hold_metadata(head: &[u8]) -> bool {
    crate::capture::pcap_reader::is_gzip(head) || head.starts_with(&SHB_BYTES)
}

impl PcapngMetadata {
    /// Walk the framed blocks, taking every name and TLS secret.
    ///
    /// Blocks are framed by their lengths and only the two kinds this reads are
    /// decoded, each on its own. It used to decode every block through one
    /// `pcap-file` reader and stop at the first it could not decode -- under a
    /// comment saying malformed blocks were skipped -- so one bad block, of any
    /// kind, silently cost every name and TLS secret after it. A block whose
    /// contents are bad is now skipped and counted; only a length that cannot
    /// be trusted stops the walk, because nothing after it can be found.
    fn collect_blocks(&mut self, frames: BlockFrames<'_>) {
        let mut section: &[u8] = &[];
        for frame in frames {
            let frame = match frame {
                Ok(frame) => frame,
                Err(offset) => {
                    self.stopped_at = Some(offset);
                    break;
                }
            };
            match frame.kind {
                SHB_TYPE => section = frame.bytes,
                NRB_TYPE | DSB_TYPE => self.take_block(decode_in_section(section, frame.bytes)),
                _ => {}
            }
        }
    }

    /// Take the names or the TLS secret from one decoded name-resolution or
    /// decryption-secrets block, or count it as malformed.
    fn take_block(&mut self, block: Option<pcap_file::pcapng::Block<'_>>) {
        use pcap_file::pcapng::Block;
        match block {
            Some(Block::NameResolution(nrb)) => {
                for rec in &nrb.records {
                    self.take_record(rec);
                }
            }
            // Decryption Secrets Block -- not a typed pcap-file block.
            Some(Block::Unknown(u)) if u.type_ == DSB_TYPE => {
                if let Some(secret) = parse_dsb_tls_secret(u.value.as_ref()) {
                    self.tls_secrets.push(secret);
                    self.key_log_blocks += 1;
                }
            }
            _ => self.malformed_blocks += 1,
        }
    }

    /// Take every name of one IPv4 or IPv6 name-resolution record. Other
    /// records are ignored.
    fn take_record(&mut self, rec: &pcap_file::pcapng::blocks::name_resolution::Record<'_>) {
        use pcap_file::pcapng::blocks::name_resolution::Record;
        let (ip, names) = match rec {
            Record::Ipv4(r) => (IpAddr::V4(r.ip_addr), &r.names),
            Record::Ipv6(r) => (IpAddr::V6(r.ip_addr), &r.names),
            _ => return,
        };
        for n in names {
            self.names.push((ip, n.to_string()));
        }
    }

    /// Log what the walk could not read: malformed blocks it skipped, and the
    /// offset where an untrustworthy length stopped it.
    fn warn_about_unread_blocks(&self, path: &Path) {
        if self.malformed_blocks > 0 {
            tracing::warn!(
                "{}: skipped {} malformed name-resolution or decryption-secrets block(s); \
                 any names or TLS secrets in them were not read",
                path.display(),
                self.malformed_blocks
            );
        }
        if let Some(offset) = self.stopped_at {
            tracing::warn!(
                "{}: stopped reading pcapng metadata at byte {offset}: that block's length \
                 cannot be trusted, so names and TLS secrets after it were not read",
                path.display()
            );
        }
    }
}

/// Parse the TLS Key Log text from a Decryption Secrets Block body
/// (`Secrets Type | Secrets Length | data | pad`). Returns the secret only for
/// the TLS Key Log secret type (`"TLSK"`); other types or malformed bodies
/// yield `None`. Accepts either byte order for the header fields.
fn parse_dsb_tls_secret(value: &[u8]) -> Option<String> {
    const TLS_KEYLOG: u32 = 0x544c_534b; // "TLSK"
    if value.len() < 8 {
        return None;
    }
    let head: [u8; 4] = value[0..4].try_into().ok()?;
    let big_endian = if u32::from_le_bytes(head) == TLS_KEYLOG {
        false
    } else if u32::from_be_bytes(head) == TLS_KEYLOG {
        true
    } else {
        return None; // not a TLS Key Log DSB
    };
    let len_bytes: [u8; 4] = value[4..8].try_into().ok()?;
    let len = if big_endian {
        u32::from_be_bytes(len_bytes)
    } else {
        u32::from_le_bytes(len_bytes)
    } as usize;
    let data = value.get(8..8usize.checked_add(len)?)?;
    let s = String::from_utf8_lossy(data).into_owned();
    (!s.is_empty()).then_some(s)
}

/// The Decryption Secrets Blocks one [`strip_secrets`] removed, counted by the
/// kind of secret each carried.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StrippedSecrets {
    /// Blocks removed, keyed by [`secrets_kind_name`] of their Secrets Type.
    by_kind: std::collections::BTreeMap<String, usize>,
}

impl StrippedSecrets {
    /// Count one removed block whose Secrets Type field is `secrets_type`, or
    /// `None` for a block too short to carry one.
    pub fn record(&mut self, secrets_type: Option<u32>) {
        *self
            .by_kind
            .entry(secrets_kind_name(secrets_type))
            .or_insert(0) += 1;
    }

    /// Every block removed, of every kind.
    #[must_use]
    pub fn total(&self) -> usize {
        self.by_kind.values().sum()
    }

    /// How many blocks of the kind named `kind` were removed.
    #[must_use]
    pub fn count(&self, kind: &str) -> usize {
        self.by_kind.get(kind).copied().unwrap_or(0)
    }

    /// The removal in words, for the line `--strip-secrets` prints.
    #[must_use]
    pub fn describe(&self) -> String {
        let total = self.total();
        let noun = if total == 1 {
            "Decryption Secrets Block"
        } else {
            "Decryption Secrets Blocks"
        };
        if total == 0 {
            return format!("0 {noun} (the input had none)");
        }
        let kinds = self
            .by_kind
            .iter()
            .map(|(kind, n)| format!("{n} {kind}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{total} {noun} ({kinds})")
    }
}

/// The name of a Decryption Secrets Block's Secrets Type, as the pcapng
/// specification lists it; a type it does not list is named by its value.
#[must_use]
pub fn secrets_kind_name(secrets_type: Option<u32>) -> String {
    let name = match secrets_type {
        None => "no Secrets Type",
        Some(0x5353_484b) => "SSH Key Log",
        Some(0x544c_534b) => "TLS Key Log",
        Some(0x5541_4b4c) => "OPC UA Key Log",
        Some(0x5747_4b4c) => "WireGuard Key Log",
        Some(0x5a4e_574b) => "ZigBee NWK Key",
        Some(0x5a41_5053) => "ZigBee APS Key",
        Some(0x4553_5053) => "ESP Security Association keys",
        Some(other) => return format!("Secrets Type {other:#010x}"),
    };
    name.to_string()
}

/// Write a copy of the pcapng at `src` to `dst` with every Decryption Secrets
/// Block removed (the `editcap --discard-all-secrets` analog). All other blocks
/// are copied byte-for-byte. Written atomically (temp+rename) so a failure never
/// corrupts `dst`, and `src` is never modified. Returns the DSBs stripped,
/// counted by kind. Gzip-compressed input (`.pcapng.gz`) is inflated first, like every
/// other read path; the sanitized output is always written uncompressed.
///
/// # Arguments
///
/// * `src` - the pcapng (or `.pcapng.gz`) file to sanitize; never modified.
/// * `dst` - where the DSB-free copy is written (atomic temp+rename).
///
/// # Errors
///
/// Fails when `src` cannot be read, exceeds the size cap (on disk or after
/// inflation), is not pcapng (missing/invalid SHB), contains a truncated or
/// invalid block length, or when writing `dst` fails.
pub fn strip_secrets(src: &Path, dst: &Path) -> std::io::Result<StrippedSecrets> {
    strip_secrets_opened(std::fs::File::open(src)?, dst)
}

/// [`strip_secrets`] of a capture already open, read from its start: the
/// read of a process that dropped privileges after it opened the file.
///
/// # Errors
///
/// As [`strip_secrets`].
pub fn strip_secrets_opened(
    mut src: std::fs::File,
    dst: &Path,
) -> std::io::Result<StrippedSecrets> {
    use std::io::{Error, ErrorKind, Read as _, Seek as _};
    ensure_within_size_cap(src.metadata()?.len(), max_metadata_file_bytes())?;
    src.seek(std::io::SeekFrom::Start(0))?;
    let mut raw = Vec::new();
    src.read_to_end(&mut raw)?;
    let bytes = crate::capture::pcap_reader::decompress_capture(&raw)
        .map_err(|e| Error::new(ErrorKind::InvalidData, e.to_string()))?;
    // The on-disk cap above saw the compressed size; re-check what it inflated
    // to before block-walking it.
    ensure_within_size_cap(bytes.len() as u64, max_metadata_file_bytes())?;
    let frames = BlockFrames::new(&bytes).map_err(|why| Error::new(ErrorKind::InvalidData, why))?;

    let mut kept: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut stripped = StrippedSecrets::default();
    for frame in frames {
        let frame = frame.map_err(|_| {
            Error::new(
                ErrorKind::InvalidData,
                "truncated or invalid pcapng block length",
            )
        })?;
        if frame.kind == DSB_TYPE {
            // Drop this Decryption Secrets Block, counting what it carried:
            // the Secrets Type is the body's first field, in the section's
            // byte order.
            stripped.record(
                frame
                    .bytes
                    .get(8..12)
                    .filter(|_| frame.bytes.len() >= 16)
                    .map(|b| rd_u32(b, frame.big_endian)),
            );
        } else {
            kept.extend_from_slice(frame.bytes);
        }
    }

    crate::capture::atomic::write_atomic(dst, |w| w.write_all(&kept))?;
    Ok(stripped)
}

/// The Section Header Block's first four bytes. Byte-symmetric, so they read
/// the same in either byte order.
const SHB_BYTES: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
/// Section Header Block type.
const SHB_TYPE: u32 = 0x0A0D_0D0A;
/// Name Resolution Block type.
const NRB_TYPE: u32 = 0x0000_0004;
/// Decryption Secrets Block type.
const DSB_TYPE: u32 = 0x0000_000A;

/// One pcapng block, framed by its length and nothing else.
struct BlockFrame<'a> {
    /// Block type code.
    kind: u32,
    /// The whole block, header and trailer included.
    bytes: &'a [u8],
    /// The byte order of the section the block is in.
    big_endian: bool,
}

/// The blocks of a pcapng, framed by their lengths, following each section's
/// byte order. The one framing rule for this module: [`strip_secrets`] copies
/// frames and [`read_pcapng_metadata`] decodes the two kinds it reads.
///
/// Yields `Err(offset)` once, for a block whose length cannot be trusted (under
/// the 12-byte minimum or past the end of the data), and then stops: nothing
/// after an untrusted length can be found. Fewer than 8 trailing bytes are not
/// a block and end the walk quietly.
struct BlockFrames<'a> {
    /// The whole (inflated) pcapng.
    bytes: &'a [u8],
    /// Where the next block starts.
    offset: usize,
    /// The current section's byte order; another SHB resets it.
    big_endian: bool,
    /// Set after an untrusted length, so the walk yields nothing more.
    done: bool,
}

impl<'a> BlockFrames<'a> {
    /// Start at the first Section Header Block.
    ///
    /// # Errors
    ///
    /// `bytes` does not begin with a Section Header Block, or its byte-order
    /// magic is neither order.
    fn new(bytes: &'a [u8]) -> Result<Self, &'static str> {
        if bytes.len() < 12 || bytes[0..4] != SHB_BYTES {
            return Err("not a pcapng (missing Section Header Block)");
        }
        let big_endian =
            byte_order_from_shb(&bytes[8..12]).ok_or("invalid SHB byte-order magic")?;
        Ok(Self {
            bytes,
            offset: 0,
            big_endian,
            done: false,
        })
    }
}

impl<'a> Iterator for BlockFrames<'a> {
    type Item = Result<BlockFrame<'a>, usize>;

    fn next(&mut self) -> Option<Self::Item> {
        let (b, off) = (self.bytes, self.offset);
        if self.done || off + 8 > b.len() {
            return None;
        }
        // A new section (another SHB) resets the byte order.
        if b[off..off + 4] == SHB_BYTES
            && let Some(order) = b.get(off + 8..off + 12).and_then(byte_order_from_shb)
        {
            self.big_endian = order;
        }
        let kind = rd_u32(&b[off..off + 4], self.big_endian);
        let len = rd_u32(&b[off + 4..off + 8], self.big_endian) as usize;
        if len < 12 || off + len > b.len() {
            self.done = true;
            return Some(Err(off));
        }
        self.offset = off + len;
        Some(Ok(BlockFrame {
            kind,
            bytes: &b[off..off + len],
            big_endian: self.big_endian,
        }))
    }
}

/// Decode one block in the section whose header is `section`, so it is read
/// with that section's byte order. `None` when `pcap-file` cannot decode it.
fn decode_in_section(section: &[u8], block: &[u8]) -> Option<pcap_file::pcapng::Block<'static>> {
    let mut buf = Vec::with_capacity(section.len() + block.len());
    buf.extend_from_slice(section);
    buf.extend_from_slice(block);
    let mut reader = pcap_file::pcapng::PcapNgReader::new(&buf[..]).ok()?;
    reader
        .next_block()?
        .ok()
        .map(|(block, _)| block.into_owned())
}

/// Read a u32 from a 4-byte slice in the given byte order.
fn rd_u32(b: &[u8], be: bool) -> u32 {
    let a: [u8; 4] = b.try_into().unwrap_or([0; 4]);
    if be {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    }
}

/// Section byte order from an SHB byte-order magic field: `Some(true)` for
/// big-endian (`1A2B3C4D`), `Some(false)` for little-endian (`4D3C2B1A`).
fn byte_order_from_shb(magic: &[u8]) -> Option<bool> {
    match magic {
        [0x1A, 0x2B, 0x3C, 0x4D] => Some(true),
        [0x4D, 0x3C, 0x2B, 0x1A] => Some(false),
        _ => None,
    }
}

/// Tests for pcapng metadata extraction (NRB/DSB) and secret stripping,
/// including the gzip-compressed input paths.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{PcapExportMode, PcapWriter};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Sizes at/under the cap pass; one byte over is `InvalidData`.
    #[test]
    fn size_cap_rejects_oversized_and_allows_normal() -> Result<(), TestError> {
        // At/under the cap is fine; over it is rejected as invalid data so a
        // multi-GB "pcapng" can't OOM the metadata reader / stripper.
        assert!(ensure_within_size_cap(100, 1024).is_ok());
        assert!(ensure_within_size_cap(1024, 1024).is_ok());
        let err = ensure_within_size_cap(1025, 1024)
            .err()
            .ok_or("expected an error")?;
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        Ok(())
    }

    /// Helper: write a pcapng carrying an NRB for the given entries.
    fn write_pcapng_with_nrb(
        path: &Path,
        entries: &[(IpAddr, Vec<String>)],
    ) -> Result<(), TestError> {
        let mut w = PcapWriter::with_format(path, 1, None, None, true, PcapExportMode::Raw)?;
        w.write_name_resolution_block(entries)?;
        w.finish()?;
        Ok(())
    }

    /// NRB names embedded in a gzip-compressed pcapng still read back (the
    /// file-open path hands over the original compressed file).
    #[test]
    fn reads_nrb_names_from_gzip_compressed_pcapng() -> Result<(), TestError> {
        // The TUI file-open path hands this reader the ORIGINAL (possibly
        // gzip-compressed) file; embedded names must survive compression.
        use std::io::Write;
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("named.pcapng");
        let ip: IpAddr = "10.0.0.2".parse()?;
        write_pcapng_with_nrb(&plain, &[(ip, vec!["sbc-edge".to_string()])])?;

        let gz_path = dir.path().join("named.pcapng.gz");
        let mut enc = flate2::write::GzEncoder::new(
            std::fs::File::create(&gz_path)?,
            flate2::Compression::default(),
        );
        enc.write_all(&std::fs::read(&plain)?)?;
        enc.finish()?;

        let meta = read_pcapng_metadata(&gz_path)?;
        assert!(
            meta.names.contains(&(ip, "sbc-edge".to_string())),
            "gzipped pcapng must still yield NRB names, got: {:?}",
            meta.names
        );
        Ok(())
    }

    /// IPv4 and IPv6 NRB records (with multiple names) read back from a
    /// written pcapng.
    #[test]
    fn reads_nrb_names() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("named.pcapng");
        let v4: IpAddr = "10.0.0.2".parse()?;
        let v6: IpAddr = "2001:db8::1".parse()?;
        write_pcapng_with_nrb(
            &path,
            &[
                (v4, vec!["sbc-edge".to_string()]),
                (v6, vec!["v6".to_string(), "v6.example.com".to_string()]),
            ],
        )?;

        let meta = read_pcapng_metadata(&path)?;
        assert!(
            meta.names.contains(&(v4, "sbc-edge".to_string())),
            "names: {:?}",
            meta.names
        );
        assert!(meta.names.contains(&(v6, "v6".to_string())));
        assert!(meta.names.contains(&(v6, "v6.example.com".to_string())));
        Ok(())
    }

    /// A DSB written from a keylog surfaces its TLS Key Log lines.
    #[test]
    fn reads_dsb_tls_secret() -> Result<(), TestError> {
        // A pcapng carrying a Decryption Secrets Block (TLS Key Log) should
        // surface its secret lines so the decryptor can use embedded keys.
        let dir = tempfile::tempdir()?;
        let keylog = dir.path().join("keys.txt");
        std::fs::write(&keylog, b"CLIENT_RANDOM aabbccdd 00112233\n")?;
        let path = dir.path().join("withsecret.pcapng");
        {
            let mut w = PcapWriter::with_format(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::EncryptedWithDsb,
            )?;
            w.maybe_write_keylog_dsb(&keylog)?;
            w.finish()?;
        }

        let meta = read_pcapng_metadata(&path)?;
        // No assertion here prints the key-log text. The fixture's key is fake,
        // but CodeQL's rust/cleartext-logging cannot tell, and the repository
        // keeps test code clean at the source rather than dismissing alerts.
        assert_eq!(meta.tls_secrets.len(), 1, "one DSB was written");
        // The count a caller may DISPLAY, kept apart from the secret text so
        // that saying "1 embedded key log" never reads the key material.
        assert_eq!(meta.key_log_blocks, 1, "the block read must be counted");
        assert!(
            meta.tls_secrets[0].contains("CLIENT_RANDOM aabbccdd 00112233"),
            "the key-log line written was not read back intact"
        );
        Ok(())
    }

    /// A non-pcapng file yields empty metadata, not an error.
    #[test]
    fn non_pcapng_yields_empty_metadata() -> Result<(), TestError> {
        // Failure/negative case: a file that isn't pcapng must not error.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("notpcapng.bin");
        std::fs::write(&path, b"this is not a capture file")?;
        let meta = read_pcapng_metadata(&path)?;
        assert_eq!(meta, PcapngMetadata::default());
        Ok(())
    }

    /// A nonexistent path is a filesystem error.
    #[test]
    fn missing_file_errors() {
        let meta = read_pcapng_metadata(Path::new("/no/such/file.pcapng"));
        assert!(meta.is_err());
    }

    // ── Embedded secrets after the drop ───────────────────────────────────────

    /// Metadata read before the run confines itself answers for its path
    /// once the file can no longer be read there, as after a chroot or a
    /// drop to a user the file is not readable by.
    #[test]
    fn metadata_read_before_confinement_answers_after_the_file_is_gone() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = write_pcapng_with(dir.path(), "advance.pcapng", true)?;
        read_before_confinement(std::slice::from_ref(&path));
        std::fs::remove_file(&path)?;
        let meta = read_pcapng_metadata(&path)?;
        assert_eq!(meta.key_log_blocks, 1, "the DSB read in advance is kept");
        assert_eq!(meta.tls_secrets.len(), 1, "and its key log");
        Ok(())
    }

    /// An advance read that failed stays the answer for its path, even once
    /// a file is there: after a chroot the same path can name a different
    /// file, and the read made before is the one about the operator's.
    #[test]
    fn an_advance_read_that_failed_is_the_answer_for_its_path() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("late.pcapng");
        read_before_confinement(std::slice::from_ref(&path));
        let made = write_pcapng_with(dir.path(), "late.pcapng", true)?;
        assert_eq!(made, path, "the file is written where the read failed");
        let err = read_pcapng_metadata(&path)
            .err()
            .ok_or("the advance read found no file, and that must stand")?;
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
        Ok(())
    }

    /// A gzip-compressed pcapng read in advance is inflated then, as a read
    /// from disk inflates it.
    #[test]
    fn a_compressed_pcapng_read_in_advance_keeps_its_secrets() -> Result<(), TestError> {
        use std::io::Write as _;
        let dir = tempfile::tempdir()?;
        let plain = write_pcapng_with(dir.path(), "plain.pcapng", true)?;
        let gz = dir.path().join("advance.pcapng.gz");
        let mut enc = flate2::write::GzEncoder::new(
            std::fs::File::create(&gz)?,
            flate2::Compression::default(),
        );
        enc.write_all(&std::fs::read(&plain)?)?;
        enc.finish()?;
        read_before_confinement(std::slice::from_ref(&gz));
        std::fs::remove_file(&gz)?;
        let meta = read_pcapng_metadata(&gz)?;
        assert_eq!(
            meta.key_log_blocks, 1,
            "the compressed DSB read in advance is kept"
        );
        Ok(())
    }

    /// The metadata read through a descriptor is the answer for its path once
    /// the path leads nowhere: the read a run makes as the user it dropped
    /// to, through the descriptor it opened as root.
    #[test]
    fn success_metadata_read_through_a_descriptor_answers_for_its_path() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = write_pcapng_with(dir.path(), "opened.pcapng", true)?;
        let file = std::fs::File::open(&path)?;
        std::fs::remove_file(&path)?;
        read_opened_before_use(std::slice::from_ref(&path), &[Ok(file)]);
        let meta = read_pcapng_metadata(&path)?;
        assert_eq!(
            meta.key_log_blocks, 1,
            "the DSB read through the descriptor"
        );
        assert_eq!(meta.tls_secrets.len(), 1, "and its key log");
        Ok(())
    }

    /// The descriptor is read from its start, whatever its position.
    #[test]
    fn edge_a_descriptor_read_past_its_start_is_read_from_its_start() -> Result<(), TestError> {
        use std::io::Read as _;
        let dir = tempfile::tempdir()?;
        let path = write_pcapng_with(dir.path(), "moved.pcapng", true)?;
        let mut file = std::fs::File::open(&path)?;
        let mut head = [0u8; 16];
        file.read_exact(&mut head)?;
        std::fs::remove_file(&path)?;
        read_opened_before_use(std::slice::from_ref(&path), &[Ok(file)]);
        let meta = read_pcapng_metadata(&path)?;
        assert_eq!(meta.key_log_blocks, 1, "read from the first byte");
        Ok(())
    }

    /// A file that did not open is answered with its open's error.
    #[test]
    fn failure_a_file_that_did_not_open_is_answered_with_that_error() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("refused.pcapng");
        read_opened_before_use(
            std::slice::from_ref(&path),
            &[Err(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            ))],
        );
        write_pcapng_with(dir.path(), "refused.pcapng", true)?;
        let err = read_pcapng_metadata(&path)
            .err()
            .ok_or("the open failed, and that must stand for the path")?;
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        Ok(())
    }

    /// A path not read in advance is read from disk, as before.
    #[test]
    fn a_path_not_read_in_advance_is_read_from_disk() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let other = write_pcapng_with(dir.path(), "other.pcapng", true)?;
        read_before_confinement(&[dir.path().join("unrelated.pcapng")]);
        let meta = read_pcapng_metadata(&other)?;
        assert_eq!(meta.key_log_blocks, 1, "read from disk");
        Ok(())
    }

    /// A pcapng with no secrets read in advance answers, after its path is
    /// gone, with no secrets: the advance read is the answer, not a miss.
    #[test]
    fn a_pcapng_without_secrets_read_in_advance_answers_with_none() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = write_pcapng_with(dir.path(), "plain.pcapng", false)?;
        read_before_confinement(std::slice::from_ref(&path));
        std::fs::remove_file(&path)?;
        let meta = read_pcapng_metadata(&path)?;
        assert_eq!(meta.key_log_blocks, 0, "no DSB, no secrets");
        Ok(())
    }

    /// Write a pcapng carrying an NRB and (optionally) a DSB.
    fn write_pcapng_with(
        dir: &Path,
        name: &str,
        with_dsb: bool,
    ) -> Result<std::path::PathBuf, TestError> {
        let ip: IpAddr = "10.0.0.2".parse()?;
        let path = dir.join(name);
        let mut w =
            PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::EncryptedWithDsb)?;
        w.write_name_resolution_block(&[(ip, vec!["sbc-edge".to_string()])])?;
        if with_dsb {
            let keylog = dir.join("k.txt");
            std::fs::write(&keylog, b"CLIENT_RANDOM aabbccdd 00112233\n")?;
            w.maybe_write_keylog_dsb(&keylog)?;
        }
        w.finish()?;
        Ok(path)
    }

    /// Stripping removes the DSB from the copy, keeps NRB names, and leaves
    /// the source file intact.
    #[test]
    fn strip_secrets_removes_dsb_keeps_names_and_source() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let src = write_pcapng_with(dir.path(), "withsecret.pcapng", true)?;
        let dst = dir.path().join("clean.pcapng");

        let n = strip_secrets(&src, &dst)?;
        assert_eq!(n.total(), 1, "one DSB stripped");
        assert_eq!(n.count("TLS Key Log"), 1, "it was a TLS key log");

        // Output: no secrets, names preserved.
        let after = read_pcapng_metadata(&dst)?;
        assert!(after.tls_secrets.is_empty(), "secrets must be gone");
        assert!(
            after.names.iter().any(|(_, name)| name == "sbc-edge"),
            "names preserved: {:?}",
            after.names
        );
        // Source untouched.
        let src_meta = read_pcapng_metadata(&src)?;
        assert_eq!(
            src_meta.tls_secrets.len(),
            1,
            "source DSB must remain intact"
        );
        Ok(())
    }

    /// A DSB-free input strips zero blocks and produces a faithful copy.
    #[test]
    fn strip_secrets_no_dsb_returns_zero_and_copies() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let src = write_pcapng_with(dir.path(), "nodsb.pcapng", false)?;
        let dst = dir.path().join("copy.pcapng");
        assert_eq!(
            strip_secrets(&src, &dst)?.total(),
            0,
            "an input without a DSB strips nothing"
        );
        // Faithful copy: names still present.
        let after = read_pcapng_metadata(&dst)?;
        assert!(after.names.iter().any(|(_, name)| name == "sbc-edge"));
        Ok(())
    }

    // ── Owed for a --strip-secrets that reported nothing it removed ─────────

    /// A pcapng of one Section Header Block and one DSB per entry of `dsbs`,
    /// in the byte order `big_endian` names. An entry of `None` is a DSB too
    /// short to carry a Secrets Type (12 bytes, header and trailer only).
    fn pcapng_with_dsbs(big_endian: bool, dsbs: &[Option<u32>]) -> Vec<u8> {
        let w = |v: u32| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut b: Vec<u8> = Vec::new();
        b.extend_from_slice(&SHB_BYTES);
        b.extend_from_slice(&w(28));
        b.extend_from_slice(&w(0x1A2B_3C4D));
        b.extend_from_slice(&[0, 1, 0, 0]); // version 1.0 in either order
        b.extend_from_slice(&[0xFF; 8]); // section length unknown
        b.extend_from_slice(&w(28));
        for dsb in dsbs {
            let body: Vec<u8> = match dsb {
                Some(kind) => [w(*kind), w(4), *b"k=1\n"].concat(),
                None => Vec::new(),
            };
            let len = u32::try_from(12 + body.len()).unwrap_or(u32::MAX);
            b.extend_from_slice(&w(DSB_TYPE));
            b.extend_from_slice(&w(len));
            b.extend_from_slice(&body);
            b.extend_from_slice(&w(len));
        }
        b
    }

    /// Strip `bytes` (written to a temp file) and return what was removed.
    fn strip_bytes(bytes: &[u8]) -> Result<StrippedSecrets, TestError> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("in.pcapng");
        std::fs::write(&src, bytes)?;
        let dst = dir.path().join("out.pcapng");
        let stripped = strip_secrets(&src, &dst)?;
        let left = std::fs::read(&dst)?;
        assert_eq!(left.len(), 28, "only the SHB is left: {} bytes", left.len());
        Ok(stripped)
    }

    // ---- a capture already open, read through its descriptor ----

    /// `bytes` written to a file, opened, and the file removed.
    fn opened_then_removed(
        bytes: &[u8],
    ) -> Result<(tempfile::TempDir, std::fs::File, std::path::PathBuf), TestError> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("in.pcapng");
        std::fs::write(&src, bytes)?;
        let file = std::fs::File::open(&src)?;
        std::fs::remove_file(&src)?;
        let dst = dir.path().join("out.pcapng");
        Ok((dir, file, dst))
    }

    #[test]
    fn an_open_capture_is_stripped_with_its_path_gone() -> Result<(), TestError> {
        let bytes = pcapng_with_dsbs(false, &[Some(0x544c_534b), Some(0x544c_534b)]);
        let (_dir, file, dst) = opened_then_removed(&bytes)?;
        let stripped = strip_secrets_opened(file, &dst)?;
        assert_eq!(stripped, strip_bytes(&bytes)?, "the same count as by path");
        assert_eq!(std::fs::read(&dst)?.len(), 28, "only the SHB is left");
        Ok(())
    }

    #[test]
    fn an_open_capture_read_to_its_end_is_stripped_from_its_start() -> Result<(), TestError> {
        use std::io::Read as _;
        let bytes = pcapng_with_dsbs(true, &[Some(0x544c_534b)]);
        let (_dir, mut file, dst) = opened_then_removed(&bytes)?;
        let mut sink = Vec::new();
        file.read_to_end(&mut sink)?;
        let stripped = strip_secrets_opened(file, &dst)?;
        assert_eq!(
            stripped.total(),
            1,
            "a descriptor another reader left at the end is rewound"
        );
        Ok(())
    }

    #[test]
    fn an_open_file_that_is_not_pcapng_is_refused_and_nothing_is_written() -> Result<(), TestError>
    {
        let (_dir, file, dst) = opened_then_removed(b"this is no pcapng file, whatever its name")?;
        let refused = strip_secrets_opened(file, &dst);
        assert!(
            refused.is_err_and(|e| e.kind() == std::io::ErrorKind::InvalidData),
            "bytes that are not pcapng are refused"
        );
        assert!(!dst.exists(), "no output is left by a refused strip");
        Ok(())
    }

    #[test]
    fn an_open_gzip_capture_is_inflated_and_stripped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("in.pcapng");
        std::fs::write(&src, pcapng_with_dsbs(false, &[Some(0x544c_534b)]))?;
        let gz = gzip_file(&src)?;
        let file = std::fs::File::open(&gz)?;
        std::fs::remove_file(&gz)?;
        let dst = dir.path().join("out.pcapng");
        assert_eq!(
            strip_secrets_opened(file, &dst)?.total(),
            1,
            "the compressed capture's one secrets block"
        );
        assert_eq!(std::fs::read(&dst)?.len(), 28, "written uncompressed");
        Ok(())
    }

    /// Each kind the specification lists is counted under its own name.
    #[test]
    fn stripped_blocks_are_counted_by_kind() -> Result<(), TestError> {
        let tls = Some(0x544c_534b);
        let wireguard = Some(0x5747_4b4c);
        let n = strip_bytes(&pcapng_with_dsbs(false, &[tls, wireguard, tls]))?;
        assert_eq!(n.total(), 3, "three blocks were removed");
        assert_eq!(n.count("TLS Key Log"), 2, "two blocks were TLS key logs");
        assert_eq!(
            n.count("WireGuard Key Log"),
            1,
            "one block was a WireGuard key log"
        );
        Ok(())
    }

    /// The Secrets Type is read in the section's byte order.
    #[test]
    fn a_big_endian_section_names_its_kinds_too() -> Result<(), TestError> {
        let n = strip_bytes(&pcapng_with_dsbs(
            true,
            &[Some(0x5353_484b), Some(0x5a41_5053)],
        ))?;
        assert_eq!(
            n.count("SSH Key Log"),
            1,
            "the big-endian SSH type is named"
        );
        assert_eq!(
            n.count("ZigBee APS Key"),
            1,
            "the big-endian ZigBee APS type is named"
        );
        Ok(())
    }

    /// A type the specification does not list is named by its value, and a
    /// block with no body is still removed and still counted.
    #[test]
    fn an_unlisted_type_and_a_bodiless_block_are_counted() -> Result<(), TestError> {
        let n = strip_bytes(&pcapng_with_dsbs(false, &[Some(0x1234_5678), None]))?;
        assert_eq!(n.total(), 2, "both blocks were removed");
        assert_eq!(
            n.count("Secrets Type 0x12345678"),
            1,
            "an unlisted type is named by its value"
        );
        assert_eq!(n.count("no Secrets Type"), 1, "a bodiless block is counted");
        Ok(())
    }

    /// Every Secrets Type the pcapng specification lists has its name.
    #[test]
    fn every_listed_secrets_type_has_its_specification_name() {
        for (code, name) in [
            (0x5353_484b, "SSH Key Log"),
            (0x544c_534b, "TLS Key Log"),
            (0x5541_4b4c, "OPC UA Key Log"),
            (0x5747_4b4c, "WireGuard Key Log"),
            (0x5a4e_574b, "ZigBee NWK Key"),
            (0x5a41_5053, "ZigBee APS Key"),
            (0x4553_5053, "ESP Security Association keys"),
        ] {
            assert_eq!(secrets_kind_name(Some(code)), name, "{code:#x}");
        }
    }

    /// The description names the total and each kind with its count.
    #[test]
    fn the_description_names_each_kind_and_its_count() {
        let mut n = StrippedSecrets::default();
        n.record(Some(0x544c_534b));
        n.record(Some(0x544c_534b));
        n.record(Some(0x5747_4b4c));
        assert_eq!(
            n.describe(),
            "3 Decryption Secrets Blocks (2 TLS Key Log, 1 WireGuard Key Log)",
            "plural, with each kind and its count"
        );
    }

    /// One block is singular; none says the input had none.
    #[test]
    fn the_description_of_one_block_and_of_none() {
        let mut one = StrippedSecrets::default();
        one.record(Some(0x544c_534b));
        assert_eq!(
            one.describe(),
            "1 Decryption Secrets Block (1 TLS Key Log)",
            "one block is singular"
        );
        assert_eq!(
            StrippedSecrets::default().describe(),
            "0 Decryption Secrets Blocks (the input had none)",
            "none says the input had none"
        );
    }

    /// Stripping a non-pcapng file is an error (unlike metadata reading).
    #[test]
    fn strip_secrets_non_pcapng_errors() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("notpcapng.bin");
        std::fs::write(&src, b"definitely not a pcapng file")?;
        let dst = dir.path().join("out.pcapng");
        assert!(strip_secrets(&src, &dst).is_err());
        Ok(())
    }

    /// gzip-compress the file at `src` into `<src>.gz` and return that path.
    fn gzip_file(src: &Path) -> Result<std::path::PathBuf, TestError> {
        use std::io::Write;
        let gz = src.with_extension("pcapng.gz");
        let mut enc = flate2::write::GzEncoder::new(
            std::fs::File::create(&gz)?,
            flate2::Compression::default(),
        );
        enc.write_all(&std::fs::read(src)?)?;
        enc.finish()?;
        Ok(gz)
    }

    /// A `.pcapng.gz` strips transparently; the sanitized output is plain
    /// (uncompressed) pcapng.
    #[test]
    fn strip_secrets_reads_gzip_compressed_input() -> Result<(), TestError> {
        // Every other read path gunzips transparently; the sanitizer must
        // too, or a .pcapng.gz can't be stripped without a manual gunzip.
        let dir = tempfile::tempdir()?;
        let plain = write_pcapng_with(dir.path(), "withsecret.pcapng", true)?;
        let gz = gzip_file(&plain)?;
        let dst = dir.path().join("clean.pcapng");

        let n = strip_secrets(&gz, &dst)?;
        assert_eq!(n.total(), 1, "one DSB stripped from gzip input");

        // Output is a plain (uncompressed) sanitized pcapng.
        let after = read_pcapng_metadata(&dst)?;
        assert!(after.tls_secrets.is_empty(), "secrets must be gone");
        assert!(
            after.names.iter().any(|(_, name)| name == "sbc-edge"),
            "names preserved: {:?}",
            after.names
        );
        Ok(())
    }

    /// Gzip wrapping non-pcapng bytes still errors after inflation.
    #[test]
    fn strip_secrets_gzip_wrapping_non_pcapng_errors() -> Result<(), TestError> {
        use std::io::Write;
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("garbage.pcapng.gz");
        let mut enc = flate2::write::GzEncoder::new(
            std::fs::File::create(&src)?,
            flate2::Compression::default(),
        );
        enc.write_all(b"definitely not a pcapng file")?;
        enc.finish()?;
        let dst = dir.path().join("out.pcapng");
        assert!(strip_secrets(&src, &dst).is_err());
        Ok(())
    }

    /// A truncated gzip stream errors cleanly, never panics.
    #[test]
    fn strip_secrets_truncated_gzip_errors_cleanly() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let plain = write_pcapng_with(dir.path(), "withsecret.pcapng", true)?;
        let gz = gzip_file(&plain)?;
        let whole = std::fs::read(&gz)?;
        let cut = dir.path().join("truncated.pcapng.gz");
        std::fs::write(&cut, &whole[..whole.len() / 2])?;
        let dst = dir.path().join("out.pcapng");
        assert!(strip_secrets(&cut, &dst).is_err(), "no panic, clean error");
        Ok(())
    }
}

#[cfg(test)]
mod malformed_block_tests {
    //! One bad block must not cost the metadata that follows it.
    //!
    //! The reader used to stop at the first block `pcap-file` could not
    //! decode, under a comment saying it skipped them, so a single malformed
    //! block silently dropped every name and TLS secret after it and TLS
    //! decryption then failed with nothing said.

    use super::*;
    use crate::capture::{PcapExportMode, PcapWriter};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Name-resolution block type.
    const NRB: u32 = 0x0000_0004;
    /// Enhanced packet block type.
    const EPB: u32 = 0x0000_0006;

    /// A pcapng with an NRB naming `early`, one naming `late`, and a DSB.
    fn fixture(dir: &Path) -> Result<Vec<u8>, TestError> {
        let path = dir.join("fixture.pcapng");
        let mut w =
            PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::EncryptedWithDsb)?;
        let early: IpAddr = "10.0.0.1".parse()?;
        let late: IpAddr = "10.0.0.2".parse()?;
        w.write_name_resolution_block(&[(early, vec!["early".to_string()])])?;
        w.write_name_resolution_block(&[(late, vec!["late".to_string()])])?;
        let keylog = dir.join("keys.txt");
        std::fs::write(&keylog, b"CLIENT_RANDOM aabbccdd 00112233\n")?;
        w.maybe_write_keylog_dsb(&keylog)?;
        w.finish()?;
        Ok(std::fs::read(&path)?)
    }

    /// Byte order of the first section, and the offset just past the first
    /// NRB, where a crafted block is spliced in.
    fn after_first_nrb(bytes: &[u8]) -> Result<(bool, usize), TestError> {
        let be = byte_order_from_shb(&bytes[8..12]).ok_or("fixture has an SHB")?;
        let mut off = 0;
        while off + 8 <= bytes.len() {
            let kind = rd_u32(&bytes[off..off + 4], be);
            let len = rd_u32(&bytes[off + 4..off + 8], be) as usize;
            if kind == NRB {
                return Ok((be, off + len));
            }
            off += len;
        }
        Err("fixture has no NRB".into())
    }

    /// A block of `kind` framed correctly around `body` (padded to 32 bits).
    fn framed(kind: u32, body: &[u8], be: bool) -> Vec<u8> {
        let mut body = body.to_vec();
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        let total = (12 + body.len()) as u32;
        let w32 = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut out = Vec::new();
        out.extend_from_slice(&w32(kind));
        out.extend_from_slice(&w32(total));
        out.extend_from_slice(&body);
        out.extend_from_slice(&w32(total));
        out
    }

    /// Whether `pcap-file` refuses to decode `block` in the fixture's section --
    /// the fixture guard, so a test cannot pass because the "malformed" block
    /// was in fact fine. Independent of the code under test.
    fn pcap_file_refuses(bytes: &[u8], block: &[u8], be: bool) -> bool {
        let shb_len = rd_u32(&bytes[4..8], be) as usize;
        let mut buf = bytes[..shb_len].to_vec();
        buf.extend_from_slice(block);
        let Ok(mut reader) = pcap_file::pcapng::PcapNgReader::new(&buf[..]) else {
            return true;
        };
        !matches!(reader.next_block(), Some(Ok(_)))
    }

    fn splice(
        bytes: &[u8],
        at: usize,
        block: &[u8],
        dir: &Path,
    ) -> Result<std::path::PathBuf, TestError> {
        let mut out = bytes[..at].to_vec();
        out.extend_from_slice(block);
        out.extend_from_slice(&bytes[at..]);
        let path = dir.join("spliced.pcapng");
        std::fs::write(&path, out)?;
        Ok(path)
    }

    fn named(meta: &PcapngMetadata, name: &str) -> bool {
        meta.names.iter().any(|(_, n)| n == name)
    }

    /// An NRB whose frame is sound and whose one IPv4 record claims 200 bytes
    /// the block does not hold is skipped, counted, and the NRB and DSB after
    /// it are still read.
    #[test]
    fn a_malformed_name_block_is_skipped_and_what_follows_is_still_read() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let bytes = fixture(dir.path())?;
        let (be, at) = after_first_nrb(&bytes)?;
        let w16 = |v: u16| if be { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut body = Vec::new();
        body.extend_from_slice(&w16(1)); // record type: IPv4
        body.extend_from_slice(&w16(200)); // claimed length: far past the block
        body.extend_from_slice(&[10, 0, 0, 9, b'x', 0, 0, 0]);
        let bad = framed(NRB, &body, be);
        assert!(
            pcap_file_refuses(&bytes, &bad, be),
            "fixture: the crafted NRB must not decode"
        );

        let meta = read_pcapng_metadata(&splice(&bytes, at, &bad, dir.path())?)?;
        assert!(named(&meta, "early"), "{meta:?}");
        assert!(
            named(&meta, "late"),
            "the NRB after the bad one was lost: {meta:?}"
        );
        assert_eq!(
            meta.tls_secrets.len(),
            1,
            "the DSB after the bad block was lost"
        );
        assert_eq!(meta.key_log_blocks, 1, "a skipped block is not a key log");
        assert_eq!(meta.malformed_blocks, 1);
        assert_eq!(meta.stopped_at, None);
        Ok(())
    }

    /// A packet block with garbage in it is none of the metadata's business:
    /// it is not decoded, so it costs nothing and is not counted.
    #[test]
    fn a_garbled_packet_block_costs_the_metadata_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let bytes = fixture(dir.path())?;
        let (be, at) = after_first_nrb(&bytes)?;
        let bad = framed(EPB, &[0xFF; 9], be);
        assert!(
            pcap_file_refuses(&bytes, &bad, be),
            "fixture: the crafted EPB must not decode"
        );

        let meta = read_pcapng_metadata(&splice(&bytes, at, &bad, dir.path())?)?;
        assert!(named(&meta, "late"), "{meta:?}");
        assert_eq!(meta.tls_secrets.len(), 1);
        assert_eq!(
            meta.malformed_blocks, 0,
            "a packet block is never decoded here"
        );
        Ok(())
    }

    /// A block whose length cannot be trusted leaves nothing after it
    /// findable, so reading stops there and says where.
    #[test]
    fn an_untrustworthy_block_length_stops_reading_and_says_where() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let bytes = fixture(dir.path())?;
        let (be, at) = after_first_nrb(&bytes)?;
        let w32 = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut bad = Vec::new();
        bad.extend_from_slice(&w32(NRB));
        bad.extend_from_slice(&w32(0x7FFF_FFF0)); // past the end of any file here
        bad.extend_from_slice(&[0; 8]);

        let meta = read_pcapng_metadata(&splice(&bytes, at, &bad, dir.path())?)?;
        assert!(named(&meta, "early"), "what came before is kept: {meta:?}");
        assert!(
            !named(&meta, "late"),
            "nothing past an untrusted length can be found"
        );
        assert_eq!(meta.stopped_at, Some(at));
        Ok(())
    }

    /// Reading a file whose walk stopped early logs where it stopped, so the
    /// loss is reported by the reader itself and not only by its caller.
    #[cfg(feature = "native")]
    #[test]
    fn reading_a_file_that_stops_early_logs_where() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let bytes = fixture(dir.path())?;
        let (be, at) = after_first_nrb(&bytes)?;
        let w32 = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut bad = Vec::new();
        bad.extend_from_slice(&w32(NRB));
        bad.extend_from_slice(&w32(0x7FFF_FFF0));
        bad.extend_from_slice(&[0; 8]);
        let path = splice(&bytes, at, &bad, dir.path())?;

        let mut read = None;
        let logs = crate::test_utils::capture_logs(tracing::Level::WARN, || {
            read = Some(read_pcapng_metadata(&path));
        });
        read.ok_or("the read ran")?
            .map_err(|e| format!("read the metadata: {e:?}"))?;
        assert!(
            logs.contains(&format!("stopped reading pcapng metadata at byte {at}")),
            "{logs}"
        );
        Ok(())
    }

    /// What the walk could not read is said, each kind once, naming the file;
    /// a walk that read everything says nothing.
    #[cfg(feature = "native")]
    #[test]
    fn what_the_walk_could_not_read_is_logged() {
        let path = Path::new("caps/x.pcapng");
        let meta = PcapngMetadata {
            malformed_blocks: 1,
            stopped_at: Some(96),
            ..Default::default()
        };
        let logs = crate::test_utils::capture_logs(tracing::Level::WARN, || {
            meta.warn_about_unread_blocks(path);
        });
        assert!(
            logs.contains(
                "caps/x.pcapng: skipped 1 malformed name-resolution or decryption-secrets block(s)"
            ),
            "{logs}"
        );
        assert!(
            logs.contains("caps/x.pcapng: stopped reading pcapng metadata at byte 96"),
            "{logs}"
        );
        let logs = crate::test_utils::capture_logs(tracing::Level::WARN, || {
            PcapngMetadata::default().warn_about_unread_blocks(path);
        });
        assert!(logs.is_empty(), "{logs}");
    }

    /// Read-back of the blocks the metadata reader takes (name resolution and
    /// decryption secrets), from bytes built here by hand rather than by
    /// `pcap-file`, so the reader is held to the pcapng specification and
    /// not to the library that decodes it.
    mod read_back {
        use super::*;

        /// A Section Header Block in either byte order.
        fn shb(be: bool) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&if be {
                0x1A2B_3C4Du32.to_be_bytes()
            } else {
                0x1A2B_3C4Du32.to_le_bytes()
            });
            body.extend_from_slice(&if be {
                1u16.to_be_bytes()
            } else {
                1u16.to_le_bytes()
            });
            body.extend_from_slice(&[0, 0]);
            body.extend_from_slice(&(-1i64).to_le_bytes());
            framed(0x0A0D_0D0A, &body, be)
        }

        /// One NRB record (or option) of `kind` around `value`, padded.
        fn tlv(kind: u16, value: &[u8], be: bool) -> Vec<u8> {
            let w16 = |v: u16| if be { v.to_be_bytes() } else { v.to_le_bytes() };
            let mut out = Vec::new();
            out.extend_from_slice(&w16(kind));
            out.extend_from_slice(&w16(value.len() as u16));
            out.extend_from_slice(value);
            out.extend(std::iter::repeat_n(0u8, (4 - value.len() % 4) % 4));
            out
        }

        /// An IPv4 record naming `names`.
        fn v4(addr: [u8; 4], names: &[&str], be: bool) -> Vec<u8> {
            let mut value = addr.to_vec();
            for n in names {
                value.extend_from_slice(n.as_bytes());
                value.push(0);
            }
            tlv(1, &value, be)
        }

        /// An IPv6 record naming `names`.
        fn v6(addr: std::net::Ipv6Addr, names: &[&str], be: bool) -> Vec<u8> {
            let mut value = addr.octets().to_vec();
            for n in names {
                value.extend_from_slice(n.as_bytes());
                value.push(0);
            }
            tlv(2, &value, be)
        }

        /// A Name Resolution Block of `records`, the end record, and
        /// `options` (already encoded, end marker included, or empty).
        fn nrb(records: &[Vec<u8>], options: &[u8], be: bool) -> Vec<u8> {
            let mut body = records.concat();
            body.extend(tlv(0, &[], be));
            body.extend_from_slice(options);
            framed(NRB, &body, be)
        }

        /// A Decryption Secrets Block of `secrets_type` holding `data`.
        fn dsb(secrets_type: u32, data: &[u8], be: bool) -> Vec<u8> {
            let w32 = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
            let mut body = Vec::new();
            body.extend_from_slice(&w32(secrets_type));
            body.extend_from_slice(&w32(data.len() as u32));
            body.extend_from_slice(data);
            framed(0x0000_000A, &body, be)
        }

        /// Write `bytes` to a file and read its metadata.
        fn read(bytes: &[u8]) -> Result<PcapngMetadata, TestError> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("hand-built.pcapng");
            std::fs::write(&path, bytes)?;
            Ok(read_pcapng_metadata(&path)?)
        }

        /// IPv4 and IPv6 records, one with two names, in either byte order.
        #[test]
        fn names_of_both_families_are_read_in_either_byte_order() -> Result<(), TestError> {
            let six: std::net::Ipv6Addr = "2001:db8::5".parse()?;
            for be in [false, true] {
                let mut f = shb(be);
                f.extend(nrb(
                    &[
                        v4([192, 0, 2, 1], &["a", "b.example.com"], be),
                        v6(six, &["six"], be),
                    ],
                    &[],
                    be,
                ));
                let meta = read(&f)?;
                assert_eq!(
                    meta.names,
                    vec![
                        (IpAddr::from([192, 0, 2, 1]), "a".to_string()),
                        (IpAddr::from([192, 0, 2, 1]), "b.example.com".to_string()),
                        (IpAddr::V6(six), "six".to_string()),
                    ],
                    "every name, in file order (big-endian {be})"
                );
                assert_eq!(
                    meta.malformed_blocks, 0,
                    "nothing malformed (big-endian {be})"
                );
            }
            Ok(())
        }

        /// A record type the reader does not know, and the block's options
        /// (a DNS server name and a comment), leave the other names intact.
        #[test]
        fn an_unknown_record_and_block_options_leave_the_names_intact() -> Result<(), TestError> {
            let mut f = shb(false);
            let options = [
                tlv(2, b"dns.example.com", false),
                tlv(1, b"names from a test", false),
                tlv(0, &[], false),
            ]
            .concat();
            f.extend(nrb(
                &[
                    tlv(0x7777, &[1, 2, 3], false),
                    v4([198, 51, 100, 7], &["kept"], false),
                ],
                &options,
                false,
            ));
            let meta = read(&f)?;
            assert_eq!(
                meta.names,
                vec![(IpAddr::from([198, 51, 100, 7]), "kept".to_string())],
                "the known record's name"
            );
            assert_eq!(meta.malformed_blocks, 0, "nothing malformed");
            Ok(())
        }

        /// A TLS key log DSB in a big-endian section is read.
        #[test]
        fn a_key_log_in_a_big_endian_section_is_read() -> Result<(), TestError> {
            let mut f = shb(true);
            f.extend(dsb(0x544C_534B, b"CLIENT_RANDOM 00 11\n", true));
            let meta = read(&f)?;
            assert_eq!(meta.key_log_blocks, 1, "one key log");
            assert_eq!(meta.tls_secrets.len(), 1, "one secret");
            assert!(
                meta.tls_secrets[0].starts_with("CLIENT_RANDOM 00 11"),
                "the key log text was not read back intact"
            );
            Ok(())
        }

        /// A DSB of another secrets type (SSH here) is not a TLS key log and
        /// is not malformed either.
        #[test]
        fn a_secrets_block_of_another_type_is_not_a_key_log() -> Result<(), TestError> {
            let mut f = shb(false);
            f.extend(dsb(0x5353_484B, b"ssh secret\n", false));
            let meta = read(&f)?;
            assert_eq!(meta.key_log_blocks, 0, "not a key log");
            assert!(meta.tls_secrets.is_empty(), "no TLS secret");
            assert_eq!(meta.malformed_blocks, 0, "not malformed");
            Ok(())
        }

        /// Names and key logs from two sections of opposite byte order.
        #[test]
        fn blocks_of_every_section_are_read() -> Result<(), TestError> {
            let mut f = shb(false);
            f.extend(nrb(&[v4([192, 0, 2, 2], &["first"], false)], &[], false));
            f.extend(shb(true));
            f.extend(nrb(&[v4([192, 0, 2, 3], &["second"], true)], &[], true));
            f.extend(dsb(0x544C_534B, b"CLIENT_RANDOM 22 33\n", true));
            let meta = read(&f)?;
            assert!(named(&meta, "first"), "section 1's name: {meta:?}");
            assert!(named(&meta, "second"), "section 2's name: {meta:?}");
            assert_eq!(meta.key_log_blocks, 1, "section 2's key log");
            Ok(())
        }

        /// A record with an address and no name is malformed (pcapng 4.5: at
        /// least one name), and the block is counted, not read in part.
        #[test]
        fn a_record_without_a_name_makes_its_block_malformed() -> Result<(), TestError> {
            let mut f = shb(false);
            f.extend(nrb(&[tlv(1, &[192, 0, 2, 9], false)], &[], false));
            f.extend(nrb(&[v4([192, 0, 2, 4], &["after"], false)], &[], false));
            let meta = read(&f)?;
            assert_eq!(meta.malformed_blocks, 1, "the nameless record's block");
            assert!(named(&meta, "after"), "the block after it: {meta:?}");
            Ok(())
        }
    }
}

/// The metadata reader decides from a file's first bytes whether there is
/// anything to read: a classic pcap, the usual input of a batch run, has no
/// metadata blocks, and reading all of it (up to the 2 GiB cap) to find that
/// out was 3.9% of a run's samples over a SIP capture and 5.4% over an RTP one.
#[cfg(test)]
mod head_peek_tests {
    use super::*;
    use crate::capture::{PcapExportMode, PcapWriter};
    use std::cell::Cell;
    use std::io::Read;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A reader that counts the bytes it hands out, and can fail once it has
    /// handed out `fail_after` bytes.
    struct Counting<'a> {
        inner: std::io::Cursor<&'a [u8]>,
        read: &'a Cell<u64>,
        fail_after: Option<u64>,
    }

    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_after.is_some_and(|at| self.read.get() >= at) {
                return Err(std::io::Error::other("injected read failure"));
            }
            let n = self.inner.read(buf)?;
            self.read.set(self.read.get() + n as u64);
            Ok(n)
        }
    }

    /// The metadata of `bytes` read through [`read_from_reader`], and how
    /// many bytes the read took from the file.
    fn read_counting(bytes: &[u8]) -> Result<(PcapngMetadata, u64), TestError> {
        read_counting_with(bytes, bytes.len() as u64, None)
    }

    /// [`read_counting`] with the length the size cap sees and a read failure.
    fn read_counting_with(
        bytes: &[u8],
        len: u64,
        fail_after: Option<u64>,
    ) -> Result<(PcapngMetadata, u64), TestError> {
        let read = Cell::new(0);
        let reader = Counting {
            inner: std::io::Cursor::new(bytes),
            read: &read,
            fail_after,
        };
        let meta = read_from_reader(Path::new("caps/t.pcap"), len, reader)?;
        Ok((meta, read.get()))
    }

    /// The metadata of `bytes` as the reader computed it before it looked at
    /// the first bytes: the whole file read, inflated, then walked.
    fn whole_file_reference(bytes: &[u8]) -> PcapngMetadata {
        let mut meta = PcapngMetadata::default();
        let Ok(bytes) = crate::capture::pcap_reader::decompress_capture(bytes) else {
            return meta;
        };
        let Ok(frames) = BlockFrames::new(&bytes) else {
            return meta;
        };
        meta.collect_blocks(frames);
        meta
    }

    /// A little-endian microsecond classic pcap: its 24-byte header and one
    /// 60-byte frame.
    fn classic_pcap(magic: [u8; 4]) -> Vec<u8> {
        let mut bytes = magic.to_vec();
        bytes.extend_from_slice(&[2, 0, 4, 0]); // version 2.4
        bytes.extend_from_slice(&[0; 8]); // thiszone, sigfigs
        bytes.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
        bytes.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
        bytes.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&60u32.to_le_bytes());
        bytes.extend_from_slice(&60u32.to_le_bytes());
        bytes.extend_from_slice(&[0xab; 60]);
        bytes
    }

    /// The bytes of a pcapng carrying one name-resolution block.
    fn pcapng_with_a_name() -> Result<Vec<u8>, TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("named.pcapng");
        let ip: IpAddr = "192.0.2.7".parse()?;
        let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
        w.write_name_resolution_block(&[(ip, vec!["sbc-edge".to_string()])])?;
        w.finish()?;
        Ok(std::fs::read(&path)?)
    }

    /// `bytes` gzip-compressed.
    fn gzipped(bytes: &[u8]) -> Result<Vec<u8>, TestError> {
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes)?;
        Ok(enc.finish()?)
    }

    #[test]
    fn a_classic_pcap_is_not_read_past_its_magic() -> Result<(), TestError> {
        let bytes = classic_pcap([0xd4, 0xc3, 0xb2, 0xa1]);
        let (meta, read) = read_counting(&bytes)?;
        assert_eq!(
            meta,
            PcapngMetadata::default(),
            "a classic pcap has no metadata"
        );
        assert!(
            read <= 4,
            "only the magic is read, not {read} of {} bytes",
            bytes.len()
        );
        Ok(())
    }

    #[test]
    fn every_classic_pcap_magic_stops_at_the_magic() -> Result<(), TestError> {
        for magic in [
            [0xd4, 0xc3, 0xb2, 0xa1], // microseconds, little-endian
            [0xa1, 0xb2, 0xc3, 0xd4], // microseconds, big-endian
            [0x4d, 0x3c, 0xb2, 0xa1], // nanoseconds, little-endian
            [0xa1, 0xb2, 0x3c, 0x4d], // nanoseconds, big-endian
        ] {
            let (meta, read) = read_counting(&classic_pcap(magic))?;
            assert_eq!(
                meta,
                PcapngMetadata::default(),
                "magic {magic:02x?}: no metadata"
            );
            assert!(read <= 4, "magic {magic:02x?}: read {read} bytes");
        }
        Ok(())
    }

    #[test]
    fn a_file_that_is_no_capture_stops_at_its_first_bytes() -> Result<(), TestError> {
        let bytes = b"this is not a capture file, and it goes on for a while".to_vec();
        let (meta, read) = read_counting(&bytes)?;
        assert_eq!(
            meta,
            PcapngMetadata::default(),
            "not a capture: no metadata"
        );
        assert!(read <= 4, "read {read} bytes of text");
        Ok(())
    }

    #[test]
    fn a_pcapng_is_read_whole_and_keeps_its_names() -> Result<(), TestError> {
        let bytes = pcapng_with_a_name()?;
        let (meta, read) = read_counting(&bytes)?;
        assert_eq!(read, bytes.len() as u64, "a pcapng is read to its end");
        assert_eq!(meta.names.len(), 1, "its name block is read");
        assert_eq!(
            meta,
            whole_file_reference(&bytes),
            "as the whole-file read found"
        );
        Ok(())
    }

    #[test]
    fn a_gzip_pcapng_is_read_whole_and_keeps_its_names() -> Result<(), TestError> {
        let bytes = gzipped(&pcapng_with_a_name()?)?;
        let (meta, read) = read_counting(&bytes)?;
        assert_eq!(read, bytes.len() as u64, "a gzip file is read to its end");
        assert_eq!(meta.names.len(), 1, "the inflated name block is read");
        assert_eq!(
            meta,
            whole_file_reference(&bytes),
            "as the whole-file read found"
        );
        Ok(())
    }

    #[test]
    fn a_gzip_classic_pcap_is_read_and_has_no_metadata() -> Result<(), TestError> {
        let bytes = gzipped(&classic_pcap([0xd4, 0xc3, 0xb2, 0xa1]))?;
        let (meta, read) = read_counting(&bytes)?;
        assert_eq!(
            read,
            bytes.len() as u64,
            "gzip is inflated before it can be judged"
        );
        assert_eq!(
            meta,
            PcapngMetadata::default(),
            "the inflated classic pcap has none"
        );
        Ok(())
    }

    #[test]
    fn an_empty_file_has_no_metadata_and_nothing_to_read() -> Result<(), TestError> {
        let (meta, read) = read_counting(&[])?;
        assert_eq!(meta, PcapngMetadata::default(), "empty: no metadata");
        assert_eq!(read, 0, "nothing to read");
        Ok(())
    }

    #[test]
    fn files_shorter_than_a_magic_match_the_whole_file_read() -> Result<(), TestError> {
        for bytes in [
            &[0x0a][..],
            &[0x0a, 0x0d],
            &[0x0a, 0x0d, 0x0d],
            &[0x1f],
            &[0x1f, 0x8b],
            &[0x1f, 0x8b, 0x08],
            &[0xd4, 0xc3, 0xb2],
        ] {
            let (meta, _) = read_counting(bytes)?;
            assert_eq!(meta, whole_file_reference(bytes), "{bytes:02x?}");
        }
        Ok(())
    }

    #[test]
    fn a_section_header_magic_without_a_section_matches_the_whole_file_read()
    -> Result<(), TestError> {
        for bytes in [
            SHB_BYTES.to_vec(),
            [&SHB_BYTES[..], &[0; 4]].concat(),
            [&SHB_BYTES[..], &[0; 4], &[1, 2, 3, 4]].concat(),
            [&SHB_BYTES[..], &[28, 0, 0, 0], &[0x4d, 0x3c, 0x2b, 0x1a]].concat(),
        ] {
            let (meta, read) = read_counting(&bytes)?;
            assert_eq!(
                read,
                bytes.len() as u64,
                "{bytes:02x?}: a pcapng magic is read on"
            );
            assert_eq!(meta, whole_file_reference(&bytes), "{bytes:02x?}");
        }
        Ok(())
    }

    #[test]
    fn the_size_cap_is_checked_before_the_first_byte_is_read() -> Result<(), TestError> {
        let bytes = classic_pcap([0xd4, 0xc3, 0xb2, 0xa1]);
        let read = Cell::new(0);
        let reader = Counting {
            inner: std::io::Cursor::new(&bytes[..]),
            read: &read,
            fail_after: None,
        };
        let err = read_from_reader(
            Path::new("caps/big.pcap"),
            max_metadata_file_bytes() + 1,
            reader,
        )
        .err()
        .ok_or("a file over the cap is refused")?;
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "as too large");
        assert_eq!(read.get(), 0, "before anything is read");
        Ok(())
    }

    #[test]
    fn a_failure_reading_the_first_bytes_is_an_error() {
        let bytes = classic_pcap([0xd4, 0xc3, 0xb2, 0xa1]);
        let got = read_counting_with(&bytes, bytes.len() as u64, Some(0));
        assert!(got.is_err(), "a read that fails at once is reported");
    }

    #[test]
    fn a_failure_reading_a_pcapng_past_its_magic_is_an_error() -> Result<(), TestError> {
        let bytes = pcapng_with_a_name()?;
        let got = read_counting_with(&bytes, bytes.len() as u64, Some(4));
        assert!(
            got.is_err(),
            "a pcapng whose body cannot be read is reported"
        );
        Ok(())
    }

    #[test]
    fn every_capture_fixture_reads_as_the_whole_file_read() -> Result<(), TestError> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut seen = 0;
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d)? {
                let path = entry?.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.to_string_lossy();
                if !(name.ends_with(".pcap") || name.ends_with(".pcapng") || name.ends_with(".gz"))
                {
                    continue;
                }
                let bytes = std::fs::read(&path)?;
                let (meta, _) = read_counting(&bytes)?;
                assert_eq!(meta, whole_file_reference(&bytes), "{name}");
                seen += 1;
            }
        }
        assert!(seen >= 14, "the fixtures were found ({seen})");
        Ok(())
    }
}
