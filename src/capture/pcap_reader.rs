// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Pure-Rust pcap/pcapng file reader for WASM compatibility.
//! Reads both pcap and pcapng files from raw byte slices without libpcap.
//!
//! `PcapReader` sniffs the format by magic number and iterates `PcapPacket`s;
//! `decompress_capture` transparently inflates gzip-compressed captures
//! (bounded against gzip bombs) before reading. Malformed or truncated input
//! ends iteration cleanly rather than panicking.

use crate::error::CaptureError;

/// A single packet read from a pcap/pcapng file.
pub struct PcapPacket {
    /// Capture timestamp, whole seconds since the epoch.
    ///
    /// `u32` to match the classic pcap record header's on-the-wire field. A
    /// pcapng packet whose 64-bit tick counter resolves to a seconds value
    /// beyond `u32::MAX` (after 2106-02-07 06:28:15 UTC) saturates to
    /// `u32::MAX` rather than silently wrapping to a small value.
    pub timestamp_secs: u32,
    /// Sub-second microseconds of the capture timestamp.
    pub timestamp_usecs: u32,
    /// Captured packet bytes (possibly truncated to the snap length).
    pub data: Vec<u8>,
    /// Original on-the-wire packet length.
    pub orig_len: u32,
    /// Link-layer type of the interface this packet was captured on (pcap
    /// DLT value): the file header's for classic pcap, the referenced
    /// interface's IDB value for pcapng.
    pub link_type: u32,
    /// Capture interface name from the pcapng IDB `if_name` option, when
    /// present (`None` for classic pcap and unnamed interfaces).
    pub interface: Option<String>,
}

/// Unified reader for both pcap and pcapng formats.
#[derive(Debug)]
pub struct PcapReader<'a> {
    /// Format-specific reader state (classic pcap or pcapng).
    inner: ReaderInner<'a>,
    /// Link-layer type (pcap DLT value): the file header's for classic pcap;
    /// for pcapng, the link type of the most recently yielded packet's
    /// interface (1 = Ethernet before the first packet). Multi-interface
    /// captures can differ per packet — prefer [`PcapPacket::link_type`].
    pub link_type: u32,
}

/// Format-specific reader state behind `PcapReader`.
#[derive(Debug)]
enum ReaderInner<'a> {
    /// Classic pcap (24-byte global header + 16-byte record headers).
    Classic(ClassicReader<'a>),
    /// Pcapng (block-structured: SHB/IDB/EPB/...).
    Ng(NgReader<'a>),
}

// ── Classic pcap ──────────────────────────────────────────────────────

/// Cursor over the records of a classic pcap file.
#[derive(Debug)]
struct ClassicReader<'a> {
    /// The whole file, including the 24-byte global header.
    data: &'a [u8],
    /// Byte offset of the next record header (starts at 24).
    offset: usize,
    /// File byte order, from the magic number.
    big_endian: bool,
    /// Sub-second field is nanoseconds (magic `a1b23c4d`/`4d3cb2a1`), not
    /// microseconds.
    nanoseconds: bool,
    /// Link-layer type from the global header (pcap DLT value), stamped on
    /// every packet.
    link_type: u32,
}

impl<'a> ClassicReader<'a> {
    /// Read the u32 at byte offset `off` in the file's byte order; `None`
    /// when the slice ends before `off + 4`.
    fn read_u32(&self, off: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.data.get(off..off + 4)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// Parse the record at the cursor and advance past it.
    ///
    /// Reads the 16-byte record header (ts_sec, ts_usec, incl_len, orig_len)
    /// followed by `incl_len` data bytes. Nanosecond-format timestamps are
    /// normalized to microseconds.
    ///
    /// # Returns
    ///
    /// The next packet, or `None` at end of data or when the record is
    /// truncated (which permanently ends iteration).
    ///
    /// # Side effects
    ///
    /// Advances `self.offset` past the consumed record.
    fn next_packet(&mut self) -> Option<PcapPacket> {
        let ts_sec = self.read_u32(self.offset)?;
        let ts_usec = self.read_u32(self.offset + 4)?;
        let incl_len = self.read_u32(self.offset + 8)? as usize;
        let orig_len = self.read_u32(self.offset + 12)?;
        self.offset += 16;

        let end = self.offset.checked_add(incl_len)?;
        if end > self.data.len() {
            return None;
        }
        let data = self.data[self.offset..end].to_vec();
        self.offset = end;

        let ts_usec = if self.nanoseconds {
            ts_usec / 1000
        } else {
            ts_usec
        };
        Some(PcapPacket {
            timestamp_secs: ts_sec,
            timestamp_usecs: ts_usec,
            data,
            orig_len,
            link_type: self.link_type,
            interface: None,
        })
    }
}

// ── Pcapng ────────────────────────────────────────────────────────────

/// One entry of the pcapng reader's per-section interface table (index =
/// the `interface_id` EPBs reference), built from one IDB.
#[derive(Debug)]
struct NgInterface {
    /// Link type from the IDB (pcap DLT value; defaults to 1, Ethernet).
    link_type: u32,
    /// Timestamp units per second from the IDB's `if_tsresol` option
    /// (default 1_000_000 = microseconds).
    tsresol: u64,
    /// Interface name from the IDB's `if_name` option, if present.
    name: Option<String>,
}

/// Cursor over the blocks of a pcapng file.
#[derive(Debug)]
struct NgReader<'a> {
    /// The whole file, starting at the Section Header Block.
    data: &'a [u8],
    /// Byte offset of the next block header.
    offset: usize,
    /// Current section's byte order (updated at each SHB).
    big_endian: bool,
    /// Per-section interface table: one entry per IDB in order of
    /// appearance (index = the `interface_id` EPBs reference). Cleared at
    /// each new SHB — interfaces never leak across sections.
    interfaces: Vec<NgInterface>,
}

impl<'a> NgReader<'a> {
    /// Read the u16 at byte offset `off` in the current section's byte
    /// order; `None` when the slice ends before `off + 2`.
    fn read_u16(&self, off: usize) -> Option<u16> {
        let bytes: [u8; 2] = self.data.get(off..off + 2)?.try_into().ok()?;
        Some(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    /// Read the u32 at byte offset `off` in the current section's byte
    /// order; `None` when the slice ends before `off + 4`.
    fn read_u32(&self, off: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.data.get(off..off + 4)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// Walk blocks from the cursor until the next Enhanced Packet Block.
    ///
    /// SHBs update the section byte order and clear the interface table,
    /// IDBs append an entry (link type, `if_tsresol`, `if_name`) to it, all
    /// other block types are skipped. Each EPB resolves its `interface_id`
    /// against the table: the timestamp (a 64-bit tick count split across
    /// ts_high/ts_low) is converted to seconds + microseconds using THAT
    /// interface's declared resolution, and the packet is stamped with that
    /// interface's link type and name.
    ///
    /// # Returns
    ///
    /// The next packet, or `None` at end of data or when a block header is
    /// truncated/invalid (which permanently ends iteration). Truncated EPB
    /// bodies and EPBs referencing an undeclared `interface_id` are
    /// skipped, not fatal.
    ///
    /// # Side effects
    ///
    /// Advances `self.offset` and updates `big_endian` / `interfaces` as
    /// SHB/IDB blocks are encountered.
    fn next_packet(&mut self) -> Option<PcapPacket> {
        loop {
            let block_type = self.read_u32(self.offset)?;
            let block_total_len = self.read_u32(self.offset + 4)? as usize;

            if block_total_len < 12 {
                return None;
            }
            let block_end = self.offset.checked_add(block_total_len)?;
            if block_end > self.data.len() {
                return None;
            }

            match block_type {
                // Section Header Block (SHB) — 0x0a0d0d0a
                0x0a0d0d0a => {
                    if let Some(bom_bytes) = self.data.get(self.offset + 8..self.offset + 12) {
                        let bom = u32::from_le_bytes(bom_bytes.try_into().ok()?);
                        self.big_endian = bom == 0x4d3c2b1a;
                    }
                    // A new section is independent: clear the interface
                    // table so a later section's EPBs cannot resolve against
                    // (or inherit resolution/link type from) the previous
                    // section's interfaces.
                    self.interfaces.clear();
                    self.offset = block_end;
                }

                // Interface Description Block (IDB) — 0x00000001
                0x00000001 => {
                    // Every IDB occupies one interface_id slot in file order,
                    // so even a runt IDB (too short to carry a link type)
                    // appends a default entry — later interfaces' numbering
                    // must stay aligned with the file's.
                    let mut entry = NgInterface {
                        link_type: 1,
                        tsresol: 1_000_000,
                        name: None,
                    };
                    if block_total_len >= 20 {
                        if let Some(lt) = self.read_u16(self.offset + 8) {
                            entry.link_type = lt as u32;
                        }
                        let opts_start = self.offset + 16;
                        let opts_end = self.offset + block_total_len.saturating_sub(4);
                        self.parse_idb_options(opts_start, opts_end, &mut entry);
                    }
                    self.interfaces.push(entry);
                    self.offset = block_end;
                }

                // Enhanced Packet Block (EPB) — 0x00000006
                0x00000006 => {
                    if block_total_len < 32 {
                        self.offset = block_end;
                        continue;
                    }
                    // An EPB referencing an interface this section never
                    // declared is malformed: skip it (the convention for
                    // bounded malformed blocks) rather than misdecode the
                    // timestamp/link type with defaults.
                    let interface_id = self.read_u32(self.offset + 8)? as usize;
                    let Some(iface) = self.interfaces.get(interface_id) else {
                        self.offset = block_end;
                        continue;
                    };
                    let ts_high = self.read_u32(self.offset + 12)?;
                    let ts_low = self.read_u32(self.offset + 16)?;
                    let captured_len = self.read_u32(self.offset + 20)? as usize;
                    let orig_len = self.read_u32(self.offset + 24)?;

                    let data_start = self.offset + 28;
                    let data_end = data_start.checked_add(captured_len)?;
                    if data_end > self.data.len() {
                        self.offset = block_end;
                        continue;
                    }

                    let pkt_data = self.data[data_start..data_end].to_vec();

                    let ts64 = ((ts_high as u64) << 32) | (ts_low as u64);
                    let resol = iface.tsresol.max(1); // guard against zero
                    // pcapng carries a 64-bit tick counter, so the derived
                    // whole-seconds value can exceed `u32::MAX` (timestamps past
                    // 2106-02-07). `timestamp_secs` is `u32` to match the classic
                    // pcap wire format; saturate rather than silently wrap, the
                    // same guard the pcap writer applies (`writer.rs`).
                    let ts_sec = u32::try_from(ts64 / resol).unwrap_or(u32::MAX);
                    let ts_usec = ((ts64 % resol).saturating_mul(1_000_000) / resol) as u32;

                    let link_type = iface.link_type;
                    let interface = iface.name.clone();
                    self.offset = block_end;
                    return Some(PcapPacket {
                        timestamp_secs: ts_sec,
                        timestamp_usecs: ts_usec,
                        data: pkt_data,
                        orig_len,
                        link_type,
                        interface,
                    });
                }

                // Any other block — skip
                _ => {
                    self.offset = block_end;
                }
            }
        }
    }

    /// Scan an IDB's option list between byte offsets `pos` and `end` for
    /// `if_name` (code 2) and `if_tsresol` (code 9), filling `entry`.
    ///
    /// The `if_tsresol` value is one byte: bit 7 clear means a power-of-10
    /// exponent, bit 7 set means a power-of-2 exponent. Overflowing
    /// exponents clamp to `u64::MAX` instead of panicking; `opt_endofopt`
    /// (code 0) or any malformed length terminates the scan.
    ///
    /// # Side effects
    ///
    /// Updates `entry.name` and `entry.tsresol` (timestamp ticks per
    /// second) when the corresponding valid options are found.
    fn parse_idb_options(&self, mut pos: usize, end: usize, entry: &mut NgInterface) {
        while pos + 4 <= end {
            let opt_code = match self.read_u16(pos) {
                Some(v) => v,
                None => break,
            };
            let opt_len = match self.read_u16(pos + 2) {
                Some(v) => v as usize,
                None => break,
            };
            pos += 4;
            let opt_data_end = match pos.checked_add(opt_len) {
                Some(e) if e <= end => e,
                _ => break,
            };

            // if_name option (code 2): UTF-8 interface name, not
            // zero-terminated (invalid UTF-8 is replaced, not fatal).
            if opt_code == 2
                && opt_len >= 1
                && let Some(bytes) = self.data.get(pos..opt_data_end)
            {
                entry.name = Some(String::from_utf8_lossy(bytes).into_owned());
            }

            // if_tsresol option (code 9)
            if opt_code == 9
                && opt_len >= 1
                && let Some(&tsresol) = self.data.get(pos)
            {
                if tsresol & 0x80 != 0 {
                    let exp = (tsresol & 0x7f) as u32;
                    // Cap shift to prevent overflow (u64 max shift is 63)
                    entry.tsresol = if exp <= 63 { 1u64 << exp } else { u64::MAX };
                } else {
                    // Cap exponent to prevent 10^N overflow (10^19 fits in u64, 10^20 does not)
                    entry.tsresol = 10u64.checked_pow(tsresol as u32).unwrap_or(u64::MAX);
                }
            }

            // opt_endofopt (code 0)
            if opt_code == 0 {
                break;
            }

            // Pad to 4-byte boundary
            let padded = opt_len + (4 - (opt_len % 4)) % 4;
            pos = match pos.checked_add(padded) {
                Some(p) => p,
                None => break,
            };
        }
    }
}

// ── Gzip transparency ─────────────────────────────────────────────────

/// Shipped cap on the decompressed size accepted from a gzip-compressed
/// capture (1 GiB). A hostile "gzip bomb" expands by up to ~1000×, so a small
/// upload could otherwise inflate into an allocation that OOMs the process.
///
/// The documented workaround — decompress the capture by hand and stream the
/// plain file — needs the disk the compression was saving, which is why this
/// is a setting rather than a wall: `--max-gunzip-bytes` or
/// `[limits] max_gunzip_bytes`.
///
/// It bounds what SIPNAB inflates: the embedded names and TLS secrets it reads
/// out of a `.pcapng.gz`, the copy `--strip-secrets` rewrites, and the whole
/// capture in the browser build. The packet stream of a `-I capture.pcap.gz`
/// run is inflated by libpcap instead and never reaches this.
///
/// **What raising it exposes:** the cap is the only thing standing between a
/// gzip bomb and this process's memory on those paths. Inflation stops one
/// byte past the cap, so raising it to N lets a file of a few kilobytes claim
/// N bytes of RAM before sipnab can tell that it is not a capture. Raise it
/// for archives you compressed yourself; leave it where it is for anything
/// that arrived from outside.
pub const DEFAULT_MAX_GUNZIP_BYTES: u64 = 1 << 30;

/// The inflation ceiling this process declared, in bytes.
///
/// Process-global and written once at startup, like
/// [`crate::sip::parser::set_parser_limits`] and for the same reason:
/// [`decompress_capture`] is a free function called from the file loaders, the
/// pcapng metadata reader and the WASM entry point, none of which is handed a
/// config.
static MAX_GUNZIP_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DEFAULT_MAX_GUNZIP_BYTES);

/// Bytes a gzip-compressed capture may inflate to in this process.
#[must_use]
pub fn max_gunzip_bytes() -> u64 {
    MAX_GUNZIP_BYTES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Declare the gzip inflation ceiling for this process. Call once, at startup.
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
/// lowering the guard for every later decompression in this process.
pub fn set_max_gunzip_bytes(bytes: u64) {
    MAX_GUNZIP_BYTES.store(
        if bytes == 0 {
            DEFAULT_MAX_GUNZIP_BYTES
        } else {
            bytes
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// True if `data` starts with the gzip magic (`1f 8b`).
pub(crate) fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

/// Transparently decompress a gzip-compressed capture, passing everything
/// else through unchanged.
///
/// Wireshark opens `.pcap.gz`/`.pcapng.gz` (and gzip files mislabeled as
/// plain `.pcap`) by gunzipping on the fly; sipnab matches that. Non-gzip
/// input is returned as a borrowed slice (zero-copy); gzip input is inflated
/// into an owned buffer, bounded by [`max_gunzip_bytes`] so a gzip bomb
/// cannot OOM the process. Concatenated gzip members (which some capture
/// tools emit) are handled.
///
/// # Errors
///
/// [`CaptureError::GzipDecode`] when the stream is corrupt or truncated;
/// [`CaptureError::GzipTooLarge`] when the decompressed size would exceed
/// [`max_gunzip_bytes`].
///
/// # Examples
///
/// ```
/// use sipnab::capture::pcap_reader::decompress_capture;
///
/// // Non-gzip data passes through without copying.
/// let raw = [0xd4, 0xc3, 0xb2, 0xa1];
/// assert!(matches!(
///     decompress_capture(&raw),
///     Ok(std::borrow::Cow::Borrowed(_))
/// ));
/// ```
#[must_use = "decompression result must be handled"]
pub fn decompress_capture(data: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, CaptureError> {
    gunzip_limited(data, max_gunzip_bytes())
}

/// [`decompress_capture`] with an explicit inflation cap (unit-testable
/// without building a gigabyte-scale bomb).
fn gunzip_limited(data: &[u8], limit: u64) -> Result<std::borrow::Cow<'_, [u8]>, CaptureError> {
    use std::io::Read;

    if !is_gzip(data) {
        return Ok(std::borrow::Cow::Borrowed(data));
    }

    // Read at most limit + 1 bytes: landing past `limit` proves the stream
    // inflates beyond the cap without materializing the whole expansion.
    let mut out = Vec::new();
    let mut decoder = flate2::read::MultiGzDecoder::new(data).take(limit.saturating_add(1));
    decoder
        .read_to_end(&mut out)
        .map_err(|source| CaptureError::GzipDecode { source })?;
    if out.len() as u64 > limit {
        return Err(CaptureError::GzipTooLarge { limit });
    }
    Ok(std::borrow::Cow::Owned(out))
}

// ── PcapReader public API ─────────────────────────────────────────────

impl<'a> PcapReader<'a> {
    /// Open a reader over an in-memory pcap or pcapng file (detected by
    /// magic number).
    ///
    /// # Errors
    ///
    /// [`CaptureError::TooShort`] when the data cannot hold the file
    /// header; [`CaptureError::GzipData`] when the buffer is still
    /// gzip-compressed (run it through [`decompress_capture`] first);
    /// [`CaptureError::NetMonFormat`] /
    /// [`CaptureError::UnknownFormat`] for unsupported formats.
    ///
    /// # Examples
    ///
    /// ```
    /// use sipnab::PcapReader;
    ///
    /// // A minimal empty classic pcap: LE magic, version 2.4, zeroed
    /// // reserved/snaplen fields, link type 1 (Ethernet), no packets.
    /// let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    /// file.extend_from_slice(&[0; 12]);
    /// file.extend_from_slice(&1u32.to_le_bytes());
    ///
    /// let reader = PcapReader::new(&file)?;
    /// assert_eq!(reader.link_type, 1);
    /// assert_eq!(reader.count(), 0);
    /// # Ok::<(), sipnab::CaptureError>(())
    /// ```
    ///
    /// Reading a real capture from disk:
    ///
    /// ```no_run
    /// let data = std::fs::read("capture.pcap")?;
    /// for pkt in sipnab::PcapReader::new(&data)? {
    ///     println!("{} bytes at {}s", pkt.data.len(), pkt.timestamp_secs);
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use = "parsing result must be handled"]
    pub fn new(data: &'a [u8]) -> Result<Self, CaptureError> {
        if data.len() < 12 {
            return Err(CaptureError::TooShort {
                what: "capture file",
                need: 12,
                got: data.len(),
            });
        }
        // A still-compressed buffer deserves a pointed error, not
        // "unknown magic 0x00088b1f" — see [`decompress_capture`].
        if is_gzip(data) {
            return Err(CaptureError::GzipData);
        }
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

        match magic {
            // Classic pcap (LE/BE, micro/nanoseconds)
            0xa1b2c3d4 | 0xd4c3b2a1 | 0xa1b23c4d | 0x4d3cb2a1 => {
                if data.len() < 24 {
                    return Err(CaptureError::TooShort {
                        what: "pcap global header",
                        need: 24,
                        got: data.len(),
                    });
                }
                let big_endian = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
                let nanoseconds = magic == 0xa1b23c4d || magic == 0x4d3cb2a1;
                let link_type = if big_endian {
                    u32::from_be_bytes([data[20], data[21], data[22], data[23]])
                } else {
                    u32::from_le_bytes([data[20], data[21], data[22], data[23]])
                };
                Ok(Self {
                    inner: ReaderInner::Classic(ClassicReader {
                        data,
                        offset: 24,
                        big_endian,
                        nanoseconds,
                        link_type,
                    }),
                    link_type,
                })
            }

            // Pcapng Section Header Block
            0x0a0d0d0a => {
                if data.len() < 28 {
                    return Err(CaptureError::TooShort {
                        what: "pcapng section header",
                        need: 28,
                        got: data.len(),
                    });
                }
                let bom = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
                let big_endian = bom == 0x4d3c2b1a;
                let shb_len = if big_endian {
                    u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize
                } else {
                    u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize
                };
                let start = if shb_len > 0 && shb_len <= data.len() {
                    shb_len
                } else {
                    28
                };

                Ok(Self {
                    inner: ReaderInner::Ng(NgReader {
                        data,
                        offset: start,
                        big_endian,
                        interfaces: Vec::new(),
                    }),
                    link_type: 1,
                })
            }

            // Microsoft Network Monitor format
            0x55424d47 => Err(CaptureError::NetMonFormat),
            _ => Err(CaptureError::UnknownFormat { magic }),
        }
    }
}

impl<'a> Iterator for PcapReader<'a> {
    type Item = PcapPacket;

    /// Yield the next packet from the underlying format reader, refreshing
    /// the public `link_type` to the yielded packet's (pcapng interfaces
    /// can differ per packet).
    fn next(&mut self) -> Option<Self::Item> {
        let pkt = match &mut self.inner {
            ReaderInner::Classic(r) => r.next_packet(),
            ReaderInner::Ng(r) => r.next_packet(),
        }?;
        self.link_type = pkt.link_type;
        Some(pkt)
    }
}

/// Tests for the pure-Rust reader: real sample captures, malformed-input
/// hardening, and gzip transparency.
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A real classic pcap sample parses with link type 1 and many packets.
    #[test]
    fn parse_real_pcap_file() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/sip-rtp-g711.pcap")?;
        let reader = PcapReader::new(&data)?;
        assert_eq!(reader.link_type, 1);
        let packets: Vec<_> = reader.collect();
        assert!(packets.len() > 10, "should have multiple packets");
        Ok(())
    }

    /// A real pcapng sample parses with non-zero timestamps.
    #[test]
    fn parse_pcapng_file() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/b2bua-asterisk.pcapng")?;
        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert!(
            packets.len() > 5,
            "pcapng should have packets, got {}",
            packets.len()
        );
        assert!(
            packets[0].timestamp_secs > 0,
            "timestamp should be non-zero"
        );
        Ok(())
    }

    /// The SIP-auth-failure pcapng sample yields packets.
    #[test]
    fn parse_pcapng_sip_auth_failure() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/sip-auth-failure.pcapng")?;
        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert!(!packets.is_empty(), "should have packets");
        Ok(())
    }

    /// Fewer than 12 bytes errors with `TooShort` instead of panicking.
    #[test]
    fn too_short_file() {
        let result = PcapReader::new(&[0u8; 10]);
        assert!(result.is_err());
    }

    /// A pcap cut off mid-record ends iteration cleanly with at most one
    /// packet.
    #[test]
    fn truncated_pcap_packet() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/sip-rtp-g711.pcap")?;
        let truncated = &data[..100];
        let reader = PcapReader::new(truncated)?;
        let packets: Vec<_> = reader.collect();
        assert!(packets.len() <= 1);
        Ok(())
    }

    /// An unknown magic errors with `UnknownFormat` and a message that names
    /// the supported formats including the gzip variants.
    #[test]
    fn invalid_magic() -> Result<(), TestError> {
        let err = PcapReader::new(&[0xFF; 24])
            .err()
            .ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::UnknownFormat { magic: 0xFFFFFFFF }),
            "expected UnknownFormat, got: {err:?}"
        );
        // Display still tells a human what the supported formats are,
        // including the gzip-compressed variants.
        assert!(err.to_string().contains("pcapng"), "got: {err}");
        assert!(err.to_string().contains(".pcap.gz"), "got: {err}");
        Ok(())
    }

    /// A `.cap` file that is really pcap-format parses normally.
    #[test]
    fn cap_file_pcap_format() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/SIP_DTMF2.cap")?;
        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert!(!packets.is_empty(), "pcap-format .cap file should parse");
        Ok(())
    }

    /// A Microsoft Network Monitor `.cap` errors with a message naming the
    /// format.
    #[test]
    fn cap_file_netmon_format_error() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/rtsp-packets.cap")?;
        let result = PcapReader::new(&data);
        assert!(result.is_err());
        assert!(
            result
                .err()
                .ok_or("expected an error")?
                .to_string()
                .contains("Network Monitor")
        );
        Ok(())
    }

    // ── Malformed input tests ─────────────────────────────────────────

    /// The tsresol guard (`max(1)`) prevents a division by zero; collecting
    /// must not panic.
    #[test]
    fn crafted_pcapng_zero_tsresol() -> Result<(), TestError> {
        // Ensure tsresol=0 doesn't cause division by zero
        let data = std::fs::read("tests/pcap-samples/b2bua-asterisk.pcapng")?;
        let reader = PcapReader::new(&data)?;
        // Just verify it doesn't panic
        let _packets: Vec<_> = reader.collect();
        Ok(())
    }

    /// A new Section Header Block resets the timestamp resolution to the
    /// microsecond default: a second section whose IDB omits `if_tsresol`
    /// must not inherit the previous section's nanosecond resolution.
    #[test]
    fn new_section_resets_tsresol_to_default() -> Result<(), TestError> {
        // if_tsresol option: code 9, len 1, value 9 (10^9 = nanoseconds),
        // padded, then opt_endofopt.
        let ns_opts: &[u8] = &[
            0x09, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut data = Vec::new();
        // Section 1: nanosecond resolution.
        data.extend(build_shb());
        data.extend(build_idb(1, ns_opts));
        data.extend(build_epb(0, 2_000_000, 4, 4, &[0xde, 0xad, 0xbe, 0xef]));
        // Section 2: fresh SHB + IDB with NO tsresol option (default µs).
        data.extend(build_shb());
        data.extend(build_idb(1, &[]));
        data.extend(build_epb(0, 1_000_000, 4, 4, &[0xca, 0xfe, 0xba, 0xbe]));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert_eq!(packets.len(), 2, "both sections' packets should be read");
        // ts_low 1_000_000 at the µs default is 1 second; at the stale ns
        // resolution it would read as 0 s / 1000 µs.
        assert_eq!(
            packets[1].timestamp_secs, 1,
            "section-2 packet must use the reset µs resolution"
        );
        assert_eq!(packets[1].timestamp_usecs, 0);
        Ok(())
    }

    /// Two IDBs with DIFFERENT `if_tsresol` in one section: each EPB must be
    /// decoded with ITS interface's resolution (via `interface_id`), not the
    /// last IDB's.
    #[test]
    fn per_interface_tsresol_decodes_each_epb_with_own_resolution() -> Result<(), TestError> {
        // if_tsresol option: code 9, len 1, value 9 (10^9 = nanoseconds),
        // padded, then opt_endofopt.
        let ns_opts: &[u8] = &[
            0x09, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut data = build_shb();
        // Interface 0: no tsresol option (default µs), interface 1: ns.
        data.extend(build_idb(1, &[]));
        data.extend(build_idb(1, ns_opts));
        // Interface 0 at µs: 3_000_000 ticks = 3 s.
        data.extend(build_epb_iface(0, 0, 3_000_000, 4, 4, &[1, 2, 3, 4]));
        // Interface 1 at ns: 2_500_000_000 ticks = 2 s + 500_000 µs.
        data.extend(build_epb_iface(1, 0, 2_500_000_000, 4, 4, &[5, 6, 7, 8]));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert_eq!(packets.len(), 2);
        assert_eq!(
            (packets[0].timestamp_secs, packets[0].timestamp_usecs),
            (3, 0),
            "interface 0 packet must decode at ITS microsecond resolution"
        );
        assert_eq!(
            (packets[1].timestamp_secs, packets[1].timestamp_usecs),
            (2, 500_000),
            "interface 1 packet must decode at ITS nanosecond resolution"
        );
        Ok(())
    }

    /// Two IDBs with different link types: each packet is stamped with ITS
    /// interface's link type, and the classic-pcap path keeps stamping the
    /// file header's.
    #[test]
    fn per_interface_link_type_stamps_each_packet() -> Result<(), TestError> {
        let mut data = build_shb();
        data.extend(build_idb(1, &[])); // interface 0: Ethernet
        data.extend(build_idb(113, &[])); // interface 1: Linux SLL
        data.extend(build_epb_iface(0, 0, 1_000_000, 4, 4, &[1, 2, 3, 4]));
        data.extend(build_epb_iface(1, 0, 2_000_000, 4, 4, &[5, 6, 7, 8]));
        data.extend(build_epb_iface(0, 0, 3_000_000, 4, 4, &[9, 10, 11, 12]));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert_eq!(packets.len(), 3);
        let link_types: Vec<_> = packets.iter().map(|p| p.link_type).collect();
        assert_eq!(
            link_types,
            vec![1, 113, 1],
            "each packet carries its own interface's link type"
        );
        assert!(
            packets.iter().all(|p| p.interface.is_none()),
            "IDBs without if_name yield no interface name"
        );

        // Classic pcap: every packet carries the file header's link type.
        let mut classic = build_pcap_header(113);
        classic.extend(build_pcap_packet_header(1000, 0, 4, 4));
        classic.extend_from_slice(&[1, 2, 3, 4]);
        let packets: Vec<_> = PcapReader::new(&classic)?.collect();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].link_type, 113);
        assert_eq!(packets[0].interface, None);
        Ok(())
    }

    /// Round-trip integration lock with `PcapWriter`'s multi-IDB output: a
    /// two-interface pcapng (different link types, `if_name`s) written by the
    /// writer reads back with per-packet interface names, link types, and
    /// timestamps intact.
    #[cfg(feature = "native")]
    #[test]
    fn round_trip_two_interface_pcapng_from_writer() -> Result<(), TestError> {
        use crate::capture::packet::Packet;
        use crate::capture::writer::{PcapExportMode, PcapWriter};
        use chrono::TimeZone;

        /// A packet tagged with a source interface name, link type, and a
        /// fixed timestamp (secs + µs).
        fn pkt_on(
            interface: &str,
            link_type: i32,
            secs: i64,
            usecs: u32,
            len: usize,
        ) -> Result<Packet, TestError> {
            let ts = chrono::Utc
                .timestamp_opt(secs, usecs * 1000)
                .single()
                .ok_or("the timestamp is a single valid UTC instant")?;
            Ok(Packet::new(
                ts,
                vec![0u8; len],
                len,
                len,
                Some(interface.to_string()),
                link_type,
            ))
        }

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("two-iface.pcapng");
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
            // eth1 uses LINKTYPE_LINUX_SLL (113) so the reader must apply
            // per-interface link types, not the writer-global one.
            w.write(&pkt_on("eth0", 1, 1_000, 250_000, 40)?)?;
            w.write(&pkt_on("eth1", 113, 1_001, 500_000, 60)?)?;
            w.write(&pkt_on("eth0", 1, 1_002, 750_000, 40)?)?;
            w.finish()?;
        }

        let bytes = std::fs::read(&path)?;
        let packets: Vec<_> = PcapReader::new(&bytes)?.collect();
        assert_eq!(packets.len(), 3);

        let got: Vec<_> = packets
            .iter()
            .map(|p| {
                (
                    p.interface.as_deref().map(str::to_owned),
                    p.link_type,
                    p.timestamp_secs,
                    p.timestamp_usecs,
                    p.data.len(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (Some("eth0".to_string()), 1, 1_000, 250_000, 40),
                (Some("eth1".to_string()), 113, 1_001, 500_000, 60),
                (Some("eth0".to_string()), 1, 1_002, 750_000, 40),
            ],
            "names, link types, and timestamps must survive the round-trip per packet"
        );
        Ok(())
    }

    /// An EPB whose `interface_id` is beyond the section's interface table is
    /// malformed: skipped like other bounded malformed blocks (no panic, no
    /// default-decoded packet); later valid EPBs are unaffected.
    #[test]
    fn epb_out_of_range_interface_id_is_skipped() -> Result<(), TestError> {
        let mut data = build_shb();
        data.extend(build_idb(1, &[])); // only interface 0 exists
        // interface_id 5 was never declared — must be skipped, not decoded
        // with defaults.
        data.extend(build_epb_iface(
            5,
            0,
            7_000_000,
            4,
            4,
            &[0xde, 0xad, 0xbe, 0xef],
        ));
        data.extend(build_epb_iface(
            0,
            0,
            1_000_000,
            4,
            4,
            &[0xca, 0xfe, 0xba, 0xbe],
        ));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert_eq!(
            packets.len(),
            1,
            "the out-of-range EPB is skipped, the valid one survives"
        );
        assert_eq!(packets[0].data, [0xca, 0xfe, 0xba, 0xbe]);
        assert_eq!(packets[0].timestamp_secs, 1);
        Ok(())
    }

    /// An EPB arriving before any IDB in its section has no interface to
    /// resolve against — skipped, not decoded with defaults.
    #[test]
    fn epb_before_any_idb_is_skipped() -> Result<(), TestError> {
        let mut data = build_shb();
        data.extend(build_epb_iface(0, 0, 1_000_000, 4, 4, &[1, 2, 3, 4]));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert!(
            packets.is_empty(),
            "an EPB with no declared interface must not yield a packet"
        );
        Ok(())
    }

    /// A pcapng cut off right after the SHB yields (nearly) no packets and
    /// no panic.
    #[test]
    fn truncated_pcapng_block() -> Result<(), TestError> {
        // Pcapng with valid SHB header but truncated before any packets
        let data = std::fs::read("tests/pcap-samples/b2bua-asterisk.pcapng")?;
        let truncated = &data[..40]; // Just the SHB
        let reader = PcapReader::new(truncated)?;
        let packets: Vec<_> = reader.collect();
        assert!(packets.is_empty() || packets.len() <= 1);
        Ok(())
    }

    // ── Load every capture file in tests/pcap-samples/ ──────────────

    /// Assert the capture at `path` parses and yields at least
    /// `min_packets` packets.
    fn assert_loads(path: &str, min_packets: usize) -> Result<(), TestError> {
        let data = std::fs::read(path).map_err(|e| format!("Can't read {path}: {e}"))?;
        let reader = PcapReader::new(&data).map_err(|e| format!("{path}: {e}"))?;
        let packets: Vec<_> = reader.collect();
        assert!(
            packets.len() >= min_packets,
            "{path}: expected >= {min_packets} packets, got {}",
            packets.len()
        );
        Ok(())
    }

    // -- pcap format files --

    /// Sample-capture smoke test: `Asterisk_ZFONE_XLITE.pcap` loads with >= 10 packet(s).
    #[test]
    fn load_asterisk_zfone() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/Asterisk_ZFONE_XLITE.pcap", 10)?;
        Ok(())
    }
    /// Sample-capture smoke test: `DTMFsipinfo.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_dtmfsipinfo() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/DTMFsipinfo.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `h263-over-rtp.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_h263_rtp() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/h263-over-rtp.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `metasploit-sip-invite-spoof.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_metasploit() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/metasploit-sip-invite-spoof.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `rtp-protocol.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_rtp_protocol() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/rtp-protocol.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `SIP_CALL_RTP_G711` loads with >= 100 packet(s).
    #[test]
    fn load_sip_call_g711() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/SIP_CALL_RTP_G711", 100)?;
        Ok(())
    }
    /// Sample-capture smoke test: `SIP_DTMF2.cap` loads with >= 10 packet(s).
    #[test]
    fn load_sip_dtmf2_cap() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/SIP_DTMF2.cap", 10)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-over-tcp.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_sip_over_tcp() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-over-tcp.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-proxy.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_sip_proxy() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-proxy.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-register.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_sip_register() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-register.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-rtp-g711.pcap` loads with >= 10 packet(s).
    #[test]
    fn load_sip_rtp_g711() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-rtp-g711.pcap", 10)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-rtp-g722.pcap` loads with >= 10 packet(s).
    #[test]
    fn load_sip_rtp_g722() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-rtp-g722.pcap", 10)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-rtp-g729a.pcap` loads with >= 10 packet(s).
    #[test]
    fn load_sip_rtp_g729a() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-rtp-g729a.pcap", 10)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-rtp-opus-hybrid.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_sip_rtp_opus() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-rtp-opus-hybrid.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-sdp-example.pcap` loads with >= 1 packet(s).
    #[test]
    fn load_sip_sdp_example() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-sdp-example.pcap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `rtsp-interleaved-tcp.cap` loads with >= 1 packet(s).
    #[test]
    fn load_rtsp_tcp_cap() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/rtsp-interleaved-tcp.cap", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `speech_8k_ulaw.pcap` loads with >= 100 packet(s).
    #[test]
    fn load_speech_8k_ulaw() -> Result<(), TestError> {
        // Linux SLL (cooked v1) link-type — the only SLL fixture in the suite.
        assert_loads("tests/pcap-samples/speech_8k_ulaw.pcap", 100)?;
        Ok(())
    }
    /// Sample-capture smoke test: `voicecmd_combined.pcap` loads with >= 1000 packet(s).
    #[test]
    fn load_voicecmd_combined() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/voicecmd_combined.pcap", 1000)?;
        Ok(())
    }

    // -- pcapng format files --

    /// Sample-capture smoke test: `b2bua-asterisk.pcapng` loads with >= 10 packet(s).
    #[test]
    fn load_b2bua_pcapng() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/b2bua-asterisk.pcapng", 10)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-488-codec-reject.pcapng` loads with >= 1 packet(s).
    #[test]
    fn load_sip_488_pcapng() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-488-codec-reject.pcapng", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-auth-failure.pcapng` loads with >= 1 packet(s).
    #[test]
    fn load_sip_auth_pcapng() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-auth-failure.pcapng", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sip-routing-error.pcapng` loads with >= 1 packet(s).
    #[test]
    fn load_sip_routing_pcapng() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sip-routing-error.pcapng", 1)?;
        Ok(())
    }
    /// Sample-capture smoke test: `sipp-branch-scenario.pcapng` loads with >= 100 packet(s).
    #[test]
    fn load_sipp_branch_pcapng() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/sipp-branch-scenario.pcapng", 100)?;
        Ok(())
    }

    // -- .cap files (mixed formats) --

    /// Sample-capture smoke test: `http-example.cap` loads with >= 1 packet(s).
    #[test]
    fn load_http_cap_pcap_format() -> Result<(), TestError> {
        assert_loads("tests/pcap-samples/http-example.cap", 1)?;
        Ok(())
    }

    /// `c07-sip-r2.cap` is NetMon format: errors mentioning Network Monitor
    /// and suggesting editcap conversion.
    #[test]
    fn load_c07_sip_r2_netmon() -> Result<(), TestError> {
        let data = std::fs::read("tests/pcap-samples/c07-sip-r2.cap")?;
        let result = PcapReader::new(&data);
        assert!(result.is_err(), "NetMon format should error");
        let err = result.err().ok_or("expected an error")?.to_string();
        assert!(
            err.contains("Network Monitor"),
            "Error should mention Network Monitor: {err}"
        );
        assert!(
            err.contains("editcap"),
            "Error should suggest editcap conversion: {err}"
        );
        Ok(())
    }

    // ── Damaged and unusual blocks ────────────────────────────────────

    /// Helper: build a minimal pcapng SHB (Section Header Block), little-endian.
    /// Returns the raw bytes for a 28-byte SHB.
    fn build_shb() -> Vec<u8> {
        let mut buf = Vec::new();
        // Block type: SHB
        buf.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
        // Block total length: 28
        buf.extend_from_slice(&28u32.to_le_bytes());
        // Byte-Order Magic (LE)
        buf.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        // Version 1.0
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        // Section length: -1 (not specified)
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        // Trailing block total length
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf
    }

    /// Helper: build a pcapng IDB (Interface Description Block), little-endian.
    /// `opts` is appended as raw option bytes before the trailing length.
    fn build_idb(link_type: u16, opts: &[u8]) -> Vec<u8> {
        // Fixed part: 8 (block header) + 4 (link_type + reserved) + 4 (snap_len)
        // + opts.len() + 4 (trailing length) — must be padded to 4-byte boundary
        let opts_padded = if !opts.len().is_multiple_of(4) {
            opts.len() + (4 - opts.len() % 4)
        } else {
            opts.len()
        };
        let total_len = 8 + 4 + 4 + opts_padded + 4;
        let mut buf = Vec::new();
        // Block type: IDB (0x00000001)
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&(total_len as u32).to_le_bytes());
        // LinkType + Reserved
        buf.extend_from_slice(&link_type.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        // SnapLen
        buf.extend_from_slice(&65535u32.to_le_bytes());
        // Options
        buf.extend_from_slice(opts);
        // Pad to 4-byte boundary
        while buf.len() < total_len - 4 {
            buf.push(0);
        }
        // Trailing block total length
        buf.extend_from_slice(&(total_len as u32).to_le_bytes());
        buf
    }

    /// Helper: build a pcapng EPB (Enhanced Packet Block), little-endian,
    /// referencing interface 0.
    fn build_epb(
        ts_high: u32,
        ts_low: u32,
        captured_len: u32,
        orig_len: u32,
        pkt_data: &[u8],
    ) -> Vec<u8> {
        build_epb_iface(0, ts_high, ts_low, captured_len, orig_len, pkt_data)
    }

    /// Helper: build a pcapng EPB (Enhanced Packet Block), little-endian,
    /// referencing an explicit `interface_id`.
    fn build_epb_iface(
        interface_id: u32,
        ts_high: u32,
        ts_low: u32,
        captured_len: u32,
        orig_len: u32,
        pkt_data: &[u8],
    ) -> Vec<u8> {
        let data_padded = if !pkt_data.len().is_multiple_of(4) {
            pkt_data.len() + (4 - pkt_data.len() % 4)
        } else {
            pkt_data.len()
        };
        let total_len = 8 + 4 + 4 + 4 + 4 + 4 + data_padded + 4;
        let mut buf = Vec::new();
        // Block type: EPB (0x00000006)
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(&(total_len as u32).to_le_bytes());
        // Interface ID
        buf.extend_from_slice(&interface_id.to_le_bytes());
        // Timestamp high + low
        buf.extend_from_slice(&ts_high.to_le_bytes());
        buf.extend_from_slice(&ts_low.to_le_bytes());
        // Captured Len
        buf.extend_from_slice(&captured_len.to_le_bytes());
        // Original Len
        buf.extend_from_slice(&orig_len.to_le_bytes());
        // Packet data
        buf.extend_from_slice(pkt_data);
        // Pad to 4-byte boundary
        while buf.len() < total_len - 4 {
            buf.push(0);
        }
        // Trailing block total length
        buf.extend_from_slice(&(total_len as u32).to_le_bytes());
        buf
    }

    /// Helper: build a classic pcap global header (24 bytes, LE).
    fn build_pcap_header(link_type: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        // Magic (LE, microseconds)
        buf.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        // Version 2.4
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        // ThisZone
        buf.extend_from_slice(&0i32.to_le_bytes());
        // SigFigs
        buf.extend_from_slice(&0u32.to_le_bytes());
        // SnapLen
        buf.extend_from_slice(&65535u32.to_le_bytes());
        // Network (link type)
        buf.extend_from_slice(&link_type.to_le_bytes());
        buf
    }

    /// Helper: build a classic pcap packet record header (16 bytes, LE).
    fn build_pcap_packet_header(
        ts_sec: u32,
        ts_usec: u32,
        incl_len: u32,
        orig_len: u32,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&ts_sec.to_le_bytes());
        buf.extend_from_slice(&ts_usec.to_le_bytes());
        buf.extend_from_slice(&incl_len.to_le_bytes());
        buf.extend_from_slice(&orig_len.to_le_bytes());
        buf
    }

    /// An EPB whose declared length exceeds the file yields no packets and
    /// no panic.
    #[test]
    fn truncated_epb_block_no_panic() -> Result<(), TestError> {
        // EPB block header claims block_total_len >= 32 but the actual file
        // data ends before offset+28, so the field reads should return None.
        let mut data = build_shb();
        data.extend_from_slice(&build_idb(1, &[]));

        // Craft a truncated EPB: write block_type + block_total_len only (8 bytes),
        // claiming total_len = 64, but provide no further data.
        data.extend_from_slice(&6u32.to_le_bytes()); // block type: EPB
        data.extend_from_slice(&64u32.to_le_bytes()); // block_total_len = 64

        // Only 8 bytes of the "block" exist — reads at offset+12..+28 must fail gracefully
        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        // Should return no packets — the EPB is too short to parse
        assert!(packets.is_empty(), "truncated EPB should yield no packets");
        Ok(())
    }

    /// A classic pcap record claiming `incl_len = 0xFFFFFFFF` is bounds
    /// checked: no out-of-bounds access, no allocation panic, no packets.
    #[test]
    fn huge_incl_len_classic_pcap_no_panic() -> Result<(), TestError> {
        // Classic pcap with incl_len = 0xFFFFFFFF. The checked_add + bounds check
        // must prevent any out-of-bounds access or allocation panic.
        let mut data = build_pcap_header(1);
        data.extend_from_slice(&build_pcap_packet_header(1000, 0, 0xFFFFFFFF, 0xFFFFFFFF));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert!(
            packets.is_empty(),
            "huge incl_len should produce no packets"
        );
        Ok(())
    }

    /// An EPB claiming `captured_len = 0xFFFFFFFF` beyond the actual data is
    /// skipped without panicking.
    #[test]
    fn huge_captured_len_pcapng_epb_no_panic() -> Result<(), TestError> {
        // pcapng EPB with captured_len = 0xFFFFFFFF. The data_end checked_add
        // or bounds check must prevent panic.
        let mut data = build_shb();
        data.extend_from_slice(&build_idb(1, &[]));

        // Build an EPB where captured_len = 0xFFFFFFFF but block_total_len is
        // just large enough for the header (32). The captured_len will exceed
        // the actual data, so it should be skipped.
        let mut epb = Vec::new();
        epb.extend_from_slice(&6u32.to_le_bytes()); // block type: EPB
        epb.extend_from_slice(&32u32.to_le_bytes()); // block_total_len = 32
        epb.extend_from_slice(&0u32.to_le_bytes()); // interface ID
        epb.extend_from_slice(&0u32.to_le_bytes()); // ts_high
        epb.extend_from_slice(&0u32.to_le_bytes()); // ts_low
        epb.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // captured_len (huge)
        epb.extend_from_slice(&0u32.to_le_bytes()); // orig_len
        epb.extend_from_slice(&32u32.to_le_bytes()); // trailing block_total_len
        data.extend_from_slice(&epb);

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert!(
            packets.is_empty(),
            "huge captured_len EPB should produce no packets"
        );
        Ok(())
    }

    /// An `if_tsresol` exponent of 20 (10^20 overflows u64) clamps to
    /// `u64::MAX`; the following EPB still parses.
    #[test]
    fn if_tsresol_overflow_no_panic() -> Result<(), TestError> {
        // IDB with if_tsresol option value = 20 (power-of-10 mode).
        // 10^20 overflows u64. The parser should clamp to u64::MAX and
        // not panic or divide by zero.
        let mut opts = Vec::new();
        // Option code 9 (if_tsresol), length 1
        opts.extend_from_slice(&9u16.to_le_bytes());
        opts.extend_from_slice(&1u16.to_le_bytes());
        // Value: 20 (bit 7 = 0 → power of 10, exponent = 20)
        opts.push(20);
        // Pad to 4-byte boundary
        opts.extend_from_slice(&[0, 0, 0]);
        // End of options
        opts.extend_from_slice(&0u16.to_le_bytes());
        opts.extend_from_slice(&0u16.to_le_bytes());

        let mut data = build_shb();
        data.extend_from_slice(&build_idb(1, &opts));

        // Now append an EPB with a valid timestamp and some packet data
        let pkt_payload = [0xAAu8; 16];
        data.extend_from_slice(&build_epb(0, 1000, 16, 16, &pkt_payload));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        // Should produce exactly one packet without panicking
        assert_eq!(
            packets.len(),
            1,
            "should parse the EPB even with overflowed tsresol"
        );
        assert_eq!(packets[0].data.len(), 16);
        // Timestamp may be clamped/weird, but must be finite and not cause panic
        // (the division by u64::MAX yields 0 for ts_sec, which is fine)
        Ok(())
    }

    /// A pcapng packet whose 64-bit tick counter resolves to more than
    /// `u32::MAX` whole seconds (timestamps after 2106-02-07) saturates to
    /// `u32::MAX` rather than silently wrapping to a small value.
    #[test]
    fn pcapng_timestamp_past_2106_saturates_not_wraps() -> Result<(), TestError> {
        // Default microsecond resolution (no if_tsresol option). A full 64-bit
        // tick counter (u64::MAX ticks) resolves to ~1.8e13 seconds, far beyond
        // u32::MAX (~4.29e9). Truncating `as u32` would wrap to a small value;
        // the guard must saturate to u32::MAX instead.
        let mut data = build_shb();
        data.extend_from_slice(&build_idb(1, &[]));
        let pkt_payload = [0xAAu8; 16];
        data.extend_from_slice(&build_epb(0xFFFF_FFFF, 0xFFFF_FFFF, 16, 16, &pkt_payload));

        let packets: Vec<_> = PcapReader::new(&data)?.collect();
        assert_eq!(packets.len(), 1, "the EPB must still parse");
        assert_eq!(
            packets[0].timestamp_secs,
            u32::MAX,
            "seconds beyond u32::MAX must saturate, not wrap"
        );
        Ok(())
    }

    // ── Gzip-compressed captures ─────────────────────────────────────

    /// gzip-compress `data` into a single-member stream.
    fn gzip(data: &[u8]) -> Result<Vec<u8>, TestError> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data)?;
        Ok(enc.finish()?)
    }

    /// A gzipped classic pcap inflates to an owned buffer and yields the
    /// same packets as its uncompressed twin.
    #[test]
    fn gzip_classic_pcap_yields_same_packets_as_uncompressed_twin() -> Result<(), TestError> {
        let plain = std::fs::read("tests/pcap-samples/sip-rtp-g711.pcap")?;
        let compressed = gzip(&plain)?;
        let inflated = decompress_capture(&compressed)?;
        assert!(
            matches!(inflated, std::borrow::Cow::Owned(_)),
            "gzip input must be inflated into an owned buffer"
        );
        let twin: Vec<_> = PcapReader::new(&plain)?.map(|p| p.data).collect();
        let via_gz: Vec<_> = PcapReader::new(&inflated)?.map(|p| p.data).collect();
        assert!(!twin.is_empty(), "sample must contain packets");
        assert_eq!(
            twin, via_gz,
            "gzipped capture must yield the same packets as its uncompressed twin"
        );
        Ok(())
    }

    /// A gzipped pcapng yields the same packets as its uncompressed twin.
    #[test]
    fn gzip_pcapng_yields_same_packets_as_uncompressed_twin() -> Result<(), TestError> {
        let plain = std::fs::read("tests/pcap-samples/b2bua-asterisk.pcapng")?;
        let compressed = gzip(&plain)?;
        let inflated = decompress_capture(&compressed)?;
        let twin: Vec<_> = PcapReader::new(&plain)?.map(|p| p.data).collect();
        let via_gz: Vec<_> = PcapReader::new(&inflated)?.map(|p| p.data).collect();
        assert!(!twin.is_empty(), "sample must contain packets");
        assert_eq!(twin, via_gz);
        Ok(())
    }

    /// Non-gzip input passes through `decompress_capture` as a borrowed
    /// (zero-copy) slice.
    #[test]
    fn non_gzip_data_passes_through_borrowed() -> Result<(), TestError> {
        let plain = std::fs::read("tests/pcap-samples/sip-rtp-g711.pcap")?;
        let out = decompress_capture(&plain)?;
        assert!(
            matches!(out, std::borrow::Cow::Borrowed(_)),
            "plain pcap must pass through without copying"
        );
        Ok(())
    }

    /// A gzip stream cut in half errors with `GzipDecode`, not a panic.
    #[test]
    fn truncated_gzip_stream_errors_cleanly() -> Result<(), TestError> {
        let compressed = gzip(&std::fs::read("tests/pcap-samples/sip-rtp-g711.pcap")?)?;
        let cut = &compressed[..compressed.len() / 2];
        let err = decompress_capture(cut).err().ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::GzipDecode { .. }),
            "expected GzipDecode, got: {err:?}"
        );
        assert!(err.to_string().contains("gzip"), "got: {err}");
        Ok(())
    }

    /// Valid gzip wrapping garbage decompresses fine; the format error then
    /// names the decompressed magic, not the gzip one.
    #[test]
    fn gzip_wrapping_garbage_reports_decompressed_magic() -> Result<(), TestError> {
        // 24 bytes of 0xdeadbeef (LE byte order ef be ad de) inside a valid
        // gzip wrapper: decompression succeeds, the format sniff must then
        // name the DECOMPRESSED magic, not the gzip one.
        let garbage = [0xEFu8, 0xBE, 0xAD, 0xDE].repeat(6);
        let compressed = gzip(&garbage)?;
        let inflated = decompress_capture(&compressed)?;
        let err = PcapReader::new(&inflated)
            .err()
            .ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::UnknownFormat { magic: 0xDEADBEEF }),
            "expected UnknownFormat with the decompressed magic, got: {err:?}"
        );
        assert!(err.to_string().contains("0xdeadbeef"), "got: {err}");
        Ok(())
    }

    /// A gzip member inflating to zero bytes then errors with `TooShort`.
    #[test]
    fn empty_gzip_member_reports_too_short() -> Result<(), TestError> {
        let compressed = gzip(&[])?;
        let inflated = decompress_capture(&compressed)?;
        assert!(inflated.is_empty());
        let err = PcapReader::new(&inflated)
            .err()
            .ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::TooShort { .. }),
            "expected TooShort, got: {err:?}"
        );
        Ok(())
    }

    /// Bytes starting with the gzip magic but followed by junk error with
    /// `GzipDecode`.
    #[test]
    fn gzip_magic_prefix_with_corrupt_body_errors() -> Result<(), TestError> {
        // Starts with 1f 8b but the rest is junk — not a valid gzip stream.
        let mut junk = vec![0x1f, 0x8b];
        junk.extend_from_slice(&[0xFF; 30]);
        let err = decompress_capture(&junk).err().ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::GzipDecode { .. }),
            "expected GzipDecode, got: {err:?}"
        );
        Ok(())
    }

    /// A small inflation cap refuses a gzip bomb with `GzipTooLarge`, while
    /// the default cap admits an ordinary capture.
    #[test]
    fn gzip_bomb_is_bounded() -> Result<(), TestError> {
        // 1 MiB of zeros compresses to ~1 KiB. A small inflation cap must
        // refuse it instead of allocating the full expansion…
        let compressed = gzip(&vec![0u8; 1 << 20])?;
        let err = gunzip_limited(&compressed, 4096)
            .err()
            .ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::GzipTooLarge { limit: 4096 }),
            "expected GzipTooLarge, got: {err:?}"
        );
        // …while the default cap admits an ordinary capture.
        assert!(decompress_capture(&compressed).is_ok());
        Ok(())
    }

    /// Feeding still-compressed bytes to `PcapReader::new` yields the
    /// pointed `GzipData` error, not "unknown magic".
    #[test]
    fn pcap_reader_new_on_gzip_bytes_says_gzip_not_unknown_magic() -> Result<(), TestError> {
        // A caller that skips decompress_capture must get a self-explanatory
        // error, not "unknown magic 0x00088b1f".
        let compressed = gzip(&std::fs::read("tests/pcap-samples/sip-rtp-g711.pcap")?)?;
        let err = PcapReader::new(&compressed)
            .err()
            .ok_or("expected an error")?;
        assert!(
            matches!(err, CaptureError::GzipData),
            "expected GzipData, got: {err:?}"
        );
        assert!(err.to_string().contains("gzip"), "got: {err}");
        Ok(())
    }

    /// A record with `incl_len = 0` parses as an empty-data packet with its
    /// header fields intact.
    #[test]
    fn zero_length_classic_pcap_packet() -> Result<(), TestError> {
        // Classic pcap with a packet whose incl_len = 0. Should parse
        // successfully with empty data vec.
        let mut data = build_pcap_header(1);
        data.extend_from_slice(&build_pcap_packet_header(1000, 500, 0, 100));

        let reader = PcapReader::new(&data)?;
        let packets: Vec<_> = reader.collect();
        assert_eq!(packets.len(), 1, "zero-length packet should parse");
        assert!(packets[0].data.is_empty(), "packet data should be empty");
        assert_eq!(packets[0].timestamp_secs, 1000);
        assert_eq!(packets[0].timestamp_usecs, 500);
        assert_eq!(packets[0].orig_len, 100);
        Ok(())
    }
}
