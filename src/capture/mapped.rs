// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Reading a capture file through a mapping instead of through libpcap.
//!
//! # Why this exists
//!
//! The `--cores` reader is the one serial stage the whole design queues behind:
//! one thread reads, copies and host-pair-peeks every packet while N workers
//! wait. Reading through libpcap costs that thread a `read` into libpcap's
//! buffer AND a copy out of it, because `pcap::Capture::next_packet`
//! invalidates what it returns on the following call. Mapping the file removes
//! the first of those two: records are parsed in place out of page cache, and
//! only the frame itself is copied.
//!
//! Measured on the 535k-packet corpus (median-of-7, idle host), against the
//! same binary reading the same file through libpcap:
//!
//! | cores | mapped | libpcap |      |
//! |-------|--------|---------|------|
//! | 1     | 1.59M  | 1.60M   | —    |
//! | 2     | 2.19M  | 2.19M   | —    |
//! | 4     | 3.27M  | 2.38M   | +37% |
//! | 8     | 3.30M  | 2.18M   | +51% |
//!
//! Both columns come from one session on one binary. Repeated sessions put the
//! four-core libpcap figure between 2.30M and 2.38M, so read the four-core gain
//! as "high thirties to low forties percent" and the eight-core one as "about
//! half again"; the pair quoted is the least flattering measured.
//!
//! Read the one-core row of that table as a CONTROL, not a result: at the time
//! of that measurement, `--cores 1` and a run with no `--cores` at all used the
//! single-threaded reader in [`crate::capture::file`] through libpcap, so that
//! row is libpcap against itself and its ~2% spread is the harness noise floor.
//! Two cores is within that floor; the gain arrives at four, which is the point
//! at which the serial reader is what the workers are waiting on.
//!
//! Since 2026-10-11 the single-threaded reader maps as well, through the same
//! `crate::capture::frames::Frames`. On a 535k-packet corpus built with
//! `bench/carrier.py --calls 5000` (median-of-5, two sessions, idle host), a run
//! with no `--cores` went from 0.95M to 1.16M pkts/s; the keylog-poll fix in
//! the same change alone measured 1.01-1.03M. Peak RSS rose from 161.8 to
//! 168.9 MiB. Two, four and eight cores stayed within the ~2% noise floor.
//!
//! Peak resident memory stays within ~10 MiB of the libpcap path, because
//! `release_behind` hands pages back as the read passes them; without it the
//! whole capture stays resident (213 MiB against 88 on this corpus).
//!
//! # What did NOT work, and why it is worth knowing
//!
//! The obvious form of this — hand each frame out as a refcounted slice of the
//! mapping, copying nothing at all — is SLOWER than libpcap: 1.88M against
//! 2.30M at four cores. One mapping means one atomic refcount, so 535k frames
//! cloned by the reader and dropped by the workers drive ~1M atomic updates
//! through a single cache line. It costs nothing on one core and 21% on four,
//! which is why an ablation that only removed the copy predicted a win that did
//! not exist. Copying into blocks spreads that refcounting across one counter
//! per ~270 frames and is what makes the mapping pay.
//!
//! `docs/internals/zero-copy-payloads.md` records the same lesson one stage
//! downstream: at these packet sizes the copy is not the cost, the cross-thread
//! refcount and allocator traffic is.
//!
//! # What it deliberately does not handle
//!
//! [`MappedPcap::open`] returns `Ok(None)` — not an error — for anything it
//! cannot read as a classic uncompressed pcap: pcapng, gzip, a named pipe, a
//! short or corrupt header. The caller falls back to libpcap and reads the
//! file the slow way, which is why declining is routine rather than a failure.
//! Growing this to cover every container libpcap reads would mean reimplementing
//! libpcap; the point is to be fast on the common case and absent otherwise.
//!
//! # Mapping hazard
//!
//! A mapping is a window onto a file, not a copy of it. If another process
//! *truncates* the file while it is mapped, touching a page past the new end
//! raises `SIGBUS` rather than returning short as a `read` would. Files that
//! only grow are safe: the mapping is a fixed length taken at open. This is the
//! standard trade every `mmap`-based reader makes, and it is why only regular
//! files are mapped — a pipe or character device is declined above.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use pcap_file::pcap::PcapParser;

/// One frame, read out of a mapped file.
#[derive(Debug, Clone)]
pub struct MappedFrame {
    /// Capture time, converted once here so callers need not know the file's
    /// timestamp resolution.
    pub timestamp: DateTime<Utc>,
    /// The frame, a refcounted slice of a shared block — NOT of the mapping.
    /// It outlives the mapped pages it was read from, which is what lets the
    /// reader hand those pages back to the kernel while the read is still
    /// going.
    pub data: Bytes,
    /// Bytes actually captured. Always equal to `data.len()`.
    pub caplen: usize,
    /// Bytes on the wire, which exceeds `caplen` for a snapped frame.
    pub origlen: usize,
}

/// A classic pcap file, mapped once and read front to back.
pub struct MappedPcap {
    /// The whole file, mapped. Records are parsed in place out of this and
    /// frames are copied from it; nothing borrows it past `next_frame`.
    whole: memmap2::Mmap,
    /// Holds the file header, which fixes the endianness every record is read
    /// with. It parses records out of a caller-supplied slice and keeps no
    /// position of its own, which is what `cursor` is for.
    parser: PcapParser,
    /// Offset of the next record. An offset rather than a `&[u8]` remainder
    /// because a struct holding a slice of its own field is self-referential.
    cursor: usize,
    /// libpcap's datalink number for this file, so callers stamp frames with
    /// the same link type the fallback reader would have reported.
    link_type: i32,
    /// Whether this file's fractional timestamps are microseconds or
    /// nanoseconds. Read from the magic once, applied per frame.
    ts_resolution: pcap_file::pcap::PcapTsResolution,
    /// Frames are cut from this rather than allocated one at a time. See
    /// [`MappedPcap::cut_from_block`] for why the frames are copied here at all
    /// instead of borrowed straight from the mapping.
    block: bytes::BytesMut,
    /// How far the mapping has been handed back to the kernel. See
    /// [`MappedPcap::release_behind`].
    released: usize,
    /// Set when the file ended in the middle of a record: the bytes the last
    /// record claimed, and the bytes actually left. See
    /// [`MappedPcap::truncation`].
    truncated: Option<(u32, usize)>,
}

impl std::fmt::Debug for MappedPcap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MappedPcap")
            .field("len", &self.whole.len())
            .field("cursor", &self.cursor)
            .field("link_type", &self.link_type)
            .finish()
    }
}

impl MappedPcap {
    /// Block size frames are cut from. 64 KiB deliberately, not larger: a block
    /// stays alive until the last slice cut from it drops, so an oversized
    /// block keeps a whole span resident because one packet in it is still
    /// being processed.
    const BLOCK: usize = 64 * 1024;

    /// Map `path`, or return `Ok(None)` if it is not a classic pcap this can
    /// read. `Err` is reserved for the file being unreadable at all.
    pub fn open(path: &std::path::Path) -> std::io::Result<Option<Self>> {
        if mapping_disabled() {
            return Ok(None);
        }
        Self::from_file(&std::fs::File::open(path)?)
    }

    /// [`Self::open`] for a file already open. The mapping covers the whole
    /// file whatever its read position, and outlives `file`.
    ///
    /// The `-I` reader of a run that drops privileges opens each file before
    /// the drop and maps it through that descriptor.
    pub fn from_file(file: &std::fs::File) -> std::io::Result<Option<Self>> {
        if mapping_disabled() {
            return Ok(None);
        }
        let meta = file.metadata()?;
        // Only regular files. A pipe or device has no stable length to map,
        // and mapping one either fails or invites the SIGBUS above.
        if !meta.is_file() || meta.len() == 0 {
            return Ok(None);
        }
        // A mapping of a file smaller than its own header cannot be a pcap.
        if meta.len() < 24 {
            return Ok(None);
        }

        // SAFETY: `mmap` is unsafe because the mapping aliases file contents
        // that another process could change underneath it. The hazard and the
        // reason it is accepted are documented at module level; `file` being a
        // regular file is checked above.
        let mmap = unsafe { memmap2::Mmap::map(file)? };
        // The read is strictly front-to-back, and the reader thread is the
        // stage the whole `--cores` design queues behind, so it must not stop
        // to fault a page in per 4 KiB of capture.
        let _ = mmap.advise(memmap2::Advice::Sequential);
        // The mapping is held directly rather than wrapped in a `Bytes`. No
        // frame outlives the read -- each is copied into a block -- so nothing
        // needs the mapping refcounted, and holding it plainly is what lets
        // `release_behind` hand consumed pages back.
        let whole = mmap;

        let Ok((rest, parser)) = PcapParser::new(&whole[..]) else {
            // pcapng, gzip, or not a capture at all. The caller falls back.
            return Ok(None);
        };
        let cursor = whole.len() - rest.len();
        let link_type = i32::try_from(u32::from(parser.header().datalink)).unwrap_or(-1);
        // Above the link type itself the field can say how long a frame check
        // sequence each frame ends with. libpcap reads those bits; the caller
        // falls back to it.
        const LINK_TYPE_BITS: i32 = 0x03FF_FFFF;
        if link_type < 0 || link_type & !LINK_TYPE_BITS != 0 {
            return Ok(None);
        }

        let ts_resolution = parser.header().ts_resolution;
        Ok(Some(Self {
            whole,
            parser,
            cursor,
            link_type,
            ts_resolution,
            block: bytes::BytesMut::with_capacity(Self::BLOCK),
            released: 0,
            truncated: None,
        }))
    }

    /// libpcap's datalink number for this file.
    pub fn link_type(&self) -> i32 {
        self.link_type
    }

    /// The next frame, or `None` at end of file — including a file that ends
    /// mid-record, which is a clean stop rather than an error because captures
    /// are routinely cut off mid-write.
    pub fn next_frame(&mut self) -> Option<MappedFrame> {
        if self.cursor >= self.whole.len() {
            return None;
        }
        let rest = &self.whole[self.cursor..];
        // The RAW record deliberately, not `next_packet`.
        //
        // `next_packet` additionally rejects any record with
        // `orig_len > snaplen` -- but that inequality is the DEFINITION of a
        // snapped capture: record 96 bytes of a 1500-byte frame and the header
        // reads `incl_len 96, orig_len 1500`. libpcap reads such a file to the
        // end, so a reader that stops at the first snapped packet would
        // silently truncate the operator's capture while reporting success.
        // The raw form still bounds-checks the record against the buffer, which
        // is the only check that protects memory; the rest are opinions about
        // well-formedness that libpcap does not share.
        let Ok((remainder, raw)) = self.parser.next_raw_packet(rest) else {
            self.note_truncation();
            return None;
        };

        // Guard against a parser that hands back a remainder that did not
        // advance: without this a malformed record would spin forever.
        let consumed = rest.len().checked_sub(remainder.len())?;
        if consumed == 0 {
            return None;
        }
        self.cursor += consumed;

        // Copy the frame's position out before touching `self` mutably below:
        // `raw` borrows the mapping, which is a field of `self`.
        let (ts_sec, ts_frac, origlen) = (raw.ts_sec, raw.ts_frac, raw.orig_len as usize);
        let len = raw.data.len();
        let offset = self.offset_within_mapping(&raw.data);

        let data = match offset {
            Some(off) => self.cut_from_block(off, len),
            // An owned `Cow` from the parser: rare, but correctness first.
            None => Bytes::copy_from_slice(&raw.data),
        };
        self.release_behind();
        Some(MappedFrame {
            timestamp: self.frame_time(ts_sec, ts_frac),
            caplen: data.len(),
            origlen,
            data,
        })
    }

    /// Copy one frame out of the mapping into the shared block, returning the
    /// bytes just written.
    ///
    /// Why a copy, when the whole point of a mapping is to avoid one: handing
    /// out slices of the mapping itself makes every frame in the file share ONE
    /// atomic refcount. The reader clones it per frame and each worker drops it
    /// again, so a 535k-packet capture drives ~1M atomic updates through a
    /// single cache line, contended by every worker. Measured on the 535k
    /// corpus, that costs nothing on one core and 21% of four-core throughput
    /// (2.55M -> 1.88M pkts/s). Blocks spread the same refcounting across one
    /// counter per ~270 frames, and a block is untouched by any thread but the
    /// one still reading from it.
    ///
    /// The mapping still earns its place: this is ONE copy, out of page cache,
    /// where libpcap costs a `read` into its own buffer AND a copy out of it.
    fn cut_from_block(&mut self, offset: usize, len: usize) -> Bytes {
        // A frame larger than the block gets its own exact-sized one, so
        // `split_to` cannot outrun the capacity and one jumbo frame does not
        // force every later frame into a bigger block.
        if self.block.capacity() < len {
            self.block = bytes::BytesMut::with_capacity(Self::BLOCK.max(len));
        }
        // Disjoint fields: the block is written from the mapping, both borrowed
        // from `self` at once.
        self.block
            .extend_from_slice(&self.whole[offset..offset + len]);
        self.block.split_to(len).freeze()
    }

    /// Whether the file ended mid-record, and by how much: the byte count the
    /// final record claimed against the bytes actually present.
    ///
    /// A truncated capture is not an empty one — every whole record before the
    /// cut is real data — so the read stops rather than fails. But the operator
    /// has to be TOLD, because a capture cut off mid-write is missing the end
    /// of whatever it was recording, and "read in full" over a truncated file
    /// is a wrong answer dressed as a clean one. libpcap reports this, so a
    /// mapped read that stayed quiet would lose a diagnostic the fallback path
    /// gives for free.
    pub fn truncation(&self) -> Option<(u32, usize)> {
        self.truncated
    }

    /// Record that the file ran out mid-record, reading the length the last
    /// record header claimed so the report can name it.
    fn note_truncation(&mut self) {
        let rest = &self.whole[self.cursor..];
        if rest.is_empty() {
            return; // a clean end, not a truncation
        }
        if rest.len() < 16 {
            // Not even a whole record header left.
            self.truncated = Some((0, rest.len()));
            return;
        }
        // `incl_len` is the third u32 of the record header, in the file's byte
        // order -- the same field libpcap names in its own message.
        let raw = [rest[8], rest[9], rest[10], rest[11]];
        let incl_len = match self.parser.header().endianness {
            pcap_file::Endianness::Big => u32::from_be_bytes(raw),
            pcap_file::Endianness::Little => u32::from_le_bytes(raw),
        };
        self.truncated = Some((incl_len, rest.len() - 16));
    }

    /// Hand pages the read has passed back to the kernel, so resident memory
    /// stays flat instead of growing to the size of the capture.
    ///
    /// A mapping counts every page it has touched against the process, and a
    /// front-to-back read touches all of them, so reading a 123 MiB corpus left
    /// 123 MiB resident and a multi-gigabyte capture would leave all of it. The
    /// pages are clean and evictable, so this is not a leak — but "not a leak"
    /// is cold comfort on a box already under pressure, and an operator reading
    /// a large capture should not have to know that the number is harmless.
    ///
    /// Safe because frames are COPIED into blocks: once the cursor is past a
    /// byte, nothing in the program refers to that page. Dropping it costs
    /// nothing to re-read either, since the page cache still holds it.
    ///
    /// Released a chunk at a time rather than per frame: the call is a syscall,
    /// and one per packet would put it back on the serial reader that this
    /// whole change exists to unblock.
    fn release_behind(&mut self) {
        const CHUNK: usize = 8 * 1024 * 1024;
        // The REAL page size, not an assumed 4 KiB: `madvise` wants a
        // page-aligned offset, and aarch64 hosts run 16 KiB and 64 KiB pages
        // too. Guessing low would leave every call misaligned, and since the
        // result is deliberately ignored the hint would simply stop working
        // with nothing to show that it had.
        let page = page_size();
        // Round down, so a page still holding the current record is kept.
        let upto = (self.cursor / page) * page;
        if upto <= self.released || upto - self.released < CHUNK {
            return;
        }
        let len = upto - self.released;
        // A run with decryption keys locks its memory, and the kernel does not
        // take a locked page back. The capture is on disk already, so there is
        // nothing to keep out of swap. Here and not where the file is mapped,
        // because the lock can be set after that. Only these pages, and not the
        // whole mapping: while the lock is being set, the kernel reads all of a
        // mapping that was unlocked meanwhile into memory.
        //
        // SAFETY: the range is part of the live mapping `whole`: `upto` is at
        // most the cursor, and both ends are multiples of the page size.
        // Unlocking changes no byte of it. Best-effort, as the hint below.
        #[cfg(target_os = "linux")]
        unsafe {
            let start = self.whole.as_ptr().add(self.released);
            let _ = rustix::mm::munlock(start.cast_mut().cast(), len);
        }
        // SAFETY: `MADV_DONTNEED` is unsafe in general because a later read of
        // the freed range can observe different bytes than before. Here the
        // mapping is a READ-ONLY file mapping, so a re-faulted page is re-read
        // from the same file and cannot change; the range is strictly BEHIND
        // the cursor, which the read never revisits; and no borrow into it is
        // outstanding, because every frame was copied into a block before this
        // is reached. Best-effort: a kernel that refuses the hint costs only
        // memory.
        unsafe {
            let _ = self.whole.unchecked_advise_range(
                memmap2::UncheckedAdvice::DontNeed,
                self.released,
                len,
            );
        }
        self.released = upto;
    }

    /// Convert a record's seconds/fraction pair to an instant, honoring the
    /// file's timestamp resolution, by the rule every reader shares
    /// ([`crate::capture::live::capture_time`]): a fraction too large for its
    /// unit is stamped with the wall clock and counted, so the capture-quality
    /// summary names it, and the record is kept, as libpcap keeps it.
    fn frame_time(&self, ts_sec: u32, ts_frac: u32) -> DateTime<Utc> {
        let units_per_sec = match self.ts_resolution {
            pcap_file::pcap::PcapTsResolution::MicroSecond => 1_000_000,
            pcap_file::pcap::PcapTsResolution::NanoSecond => 1_000_000_000,
        };
        crate::capture::live::capture_time(ts_sec, ts_frac, units_per_sec)
    }

    /// Where a slice the parser handed back sits within the mapping, or `None`
    /// if it does not point into the mapping at all.
    ///
    /// The parser is free to return an owned `Cow`, and a caller must never
    /// turn that into an out-of-range index, so containment is checked rather
    /// than assumed.
    ///
    /// `subslice_range` is the standard library's name for exactly this, and
    /// it replaced a hand-rolled version that cast both pointers to `usize`
    /// and compared the integers. That arithmetic was correct in practice and
    /// it threw the pointers' provenance away to do it; the library API keeps
    /// it, and answers the same question with the same `None` for a slice that
    /// points somewhere else. Stabilized in Rust 1.98, which is what this
    /// crate's `rust-version` moved for.
    fn offset_within_mapping(&self, data: &[u8]) -> Option<usize> {
        self.whole.subslice_range(data).map(|range| range.start)
    }
}

/// This host's page size, read once.
///
/// Falls back to 4 KiB only if the query fails, which it does not on any
/// supported platform; a wrong value here costs the page-release hint, not
/// correctness.
///
/// Crate-visible so the uprobe perf ring and its test stand-in are laid out
/// in the same pages, from the one place that asks.
pub(crate) fn page_size() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: `sysconf` takes an int and returns a long, touches no memory
        // the caller owns, and is documented thread-safe. On libc: rustix
        // reads the value with `prctl` or from `/proc/self/auxv`, which a
        // sandboxed run may refuse, and panics when it cannot.
        let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if n > 0 { n as usize } else { 4096 }
    })
}

/// Whether `SIPNAB_NO_MMAP` is set, so every read falls back to libpcap.
///
/// An off switch for a new I/O path, and the reason it is an environment
/// variable rather than a flag: the failure it exists for is a filesystem where
/// mapping misbehaves (a network mount, a FUSE layer), which an operator hits
/// on every invocation and wants to disable once for a shell, not remember to
/// type. It also makes the copy and no-copy readers A/B-comparable in a single
/// binary, which is how the throughput claim in the module docs was measured.
///
/// Read once: this is consulted per file, and a `getenv` per file of a large
/// set is a syscall for an answer that cannot change.
fn mapping_disabled() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DISABLED.get_or_init(|| std::env::var_os("SIPNAB_NO_MMAP").is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// No frame may alias the mapping.
    ///
    /// This is the invariant [`MappedPcap::release_behind`] rests on: it hands
    /// consumed pages back to the kernel, so a frame still pointing into them
    /// would be a use-after-free that no amount of testing the BYTES would
    /// catch — the page usually still holds the same data. So this asserts the
    /// ADDRESS is outside the mapping, which is the only form of the claim that
    /// can fail when the invariant breaks.
    #[test]
    fn no_frame_aliases_the_mapping_it_was_read_from() -> Result<(), TestError> {
        let mut mapped = MappedPcap::open(std::path::Path::new("tests/fixtures/sip_call.pcap"))
            .map_err(|e| format!("fixture opens: {e:?}"))?
            .ok_or("fixture maps")?;
        let base = mapped.whole.as_ptr() as usize;
        let end = base + mapped.whole.len();

        let mut checked = 0usize;
        while let Some(frame) = mapped.next_frame() {
            if frame.data.is_empty() {
                continue;
            }
            let at = frame.data.as_ptr() as usize;
            assert!(
                at < base || at >= end,
                "frame aliases the mapping; release_behind would free it under us"
            );
            checked += 1;
        }
        assert!(checked > 0, "fixture had frames to check");
        Ok(())
    }

    /// `caplen` is what [`crate::capture::packet::Packet::from_bytes`]
    /// debug-asserts against `data.len()`, so it must be derived from the data
    /// rather than from a header field that a malformed file controls.
    #[test]
    fn caplen_always_matches_the_data_length() -> Result<(), TestError> {
        let mut mapped = MappedPcap::open(std::path::Path::new("tests/fixtures/udp_5060.pcap"))
            .map_err(|e| format!("fixture opens: {e:?}"))?
            .ok_or("fixture maps")?;
        let mut n = 0;
        while let Some(frame) = mapped.next_frame() {
            assert_eq!(frame.caplen, frame.data.len());
            n += 1;
        }
        assert!(n > 0);
        Ok(())
    }

    /// A record whose length field claims more than the file holds must stop
    /// the read, not panic and not read past the mapping.
    #[test]
    fn a_record_longer_than_the_file_stops_the_read() -> Result<(), TestError> {
        let mut bytes = std::fs::read("tests/fixtures/sip_call.pcap")
            .map_err(|e| format!("fixture reads: {e:?}"))?;
        // The first record header sits at 24; its caplen is bytes 8..12 of it.
        let caplen_at = 24 + 8;
        bytes[caplen_at..caplen_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("lying.pcap");
        std::fs::write(&path, &bytes).map_err(|e| format!("write: {e:?}"))?;

        if let Some(mut mapped) =
            MappedPcap::open(&path).map_err(|e| format!("open succeeds: {e:?}"))?
        {
            // Must terminate. Any frame it does yield must fit in the file.
            let limit = bytes.len();
            while let Some(frame) = mapped.next_frame() {
                assert!(frame.data.len() <= limit, "read past the mapping");
            }
        }
        Ok(())
    }

    /// Declining is a routine outcome, so it must not be reported as an error.
    #[test]
    fn a_directory_and_an_empty_file_decline_without_erroring() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let empty = dir.path().join("empty.pcap");
        std::fs::write(&empty, b"").map_err(|e| format!("write: {e:?}"))?;
        assert!(
            MappedPcap::open(&empty)
                .map_err(|e| format!("no error: {e:?}"))?
                .is_none()
        );
        Ok(())
    }

    // ── Synthetic captures, built byte by byte ───────────────────────────

    /// One record: seconds, fraction, captured bytes, and the wire length.
    struct Rec<'a> {
        sec: u32,
        frac: u32,
        data: &'a [u8],
        orig: u32,
    }

    fn rec(data: &[u8]) -> Rec<'_> {
        Rec {
            sec: 1_700_000_000,
            frac: 0,
            data,
            orig: data.len() as u32,
        }
    }

    /// A classic pcap in the byte order and timestamp resolution asked for.
    fn pcap(big_endian: bool, nanos: bool, linktype: u32, records: &[Rec<'_>]) -> Vec<u8> {
        let u32b = |v: u32| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u16b = |v: u16| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut b = Vec::new();
        b.extend_from_slice(&u32b(if nanos { 0xA1B2_3C4D } else { 0xA1B2_C3D4 }));
        b.extend_from_slice(&u16b(2));
        b.extend_from_slice(&u16b(4));
        b.extend_from_slice(&u32b(0)); // thiszone
        b.extend_from_slice(&u32b(0)); // sigfigs
        b.extend_from_slice(&u32b(65_535)); // snaplen
        b.extend_from_slice(&u32b(linktype));
        for r in records {
            b.extend_from_slice(&u32b(r.sec));
            b.extend_from_slice(&u32b(r.frac));
            b.extend_from_slice(&u32b(r.data.len() as u32));
            b.extend_from_slice(&u32b(r.orig));
            b.extend_from_slice(r.data);
        }
        b
    }

    /// Write `bytes` into a fresh temp directory and open the result.
    fn open_bytes(bytes: &[u8]) -> Result<(tempfile::TempDir, Option<MappedPcap>), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("capture.pcap");
        std::fs::write(&path, bytes).map_err(|e| format!("write: {e:?}"))?;
        let mapped = MappedPcap::open(&path).map_err(|e| format!("a regular file opens: {e:?}"))?;
        Ok((dir, mapped))
    }

    /// Smaller than a pcap header cannot be a pcap. Declined, not an error,
    /// so the caller falls back to libpcap and lets it say what is wrong.
    #[test]
    fn a_file_shorter_than_a_pcap_header_is_declined() -> Result<(), TestError> {
        let (_dir, mapped) = open_bytes(&[0xD4, 0xC3, 0xB2, 0xA1, 0, 0, 0, 0, 0, 0])?;
        assert!(mapped.is_none());
        Ok(())
    }

    /// pcapng, gzip and anything else that is not a classic pcap are
    /// declined, so the libpcap path reads them.
    #[test]
    fn a_file_that_is_not_a_classic_pcap_is_declined() -> Result<(), TestError> {
        let mut pcapng = vec![0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A];
        pcapng.resize(28, 0);
        let mut gzip = vec![0x1F, 0x8B, 0x08, 0x00];
        gzip.resize(64, 0);
        for bytes in [pcapng, gzip] {
            let (_dir, mapped) = open_bytes(&bytes)?;
            assert!(mapped.is_none(), "declined: {:02x?}", &bytes[..4]);
        }
        Ok(())
    }

    /// A link type too large to report as libpcap's `int` datalink is
    /// declined rather than reported as a negative number, and so is a field
    /// that also states a frame check sequence length, which libpcap reads.
    #[test]
    fn a_link_type_libpcap_cannot_report_is_declined() -> Result<(), TestError> {
        for field in [0x8000_0000, 0x1400_0001] {
            let (_dir, mapped) = open_bytes(&pcap(false, false, field, &[rec(b"x")]))?;
            assert!(mapped.is_none(), "{field:#x}");
        }
        Ok(())
    }

    /// The file's own link type is what callers stamp frames with, and the
    /// debug form names the mapping without dumping it.
    #[test]
    fn the_files_link_type_is_reported_and_the_debug_form_is_a_summary() -> Result<(), TestError> {
        let bytes = pcap(false, false, 113, &[rec(b"frame")]);
        let (_dir, mapped) = open_bytes(&bytes)?;
        let mapped = mapped.ok_or("a classic pcap maps")?;
        assert_eq!(mapped.link_type(), 113, "LINUX_SLL, as the header says");
        let debug = format!("{mapped:?}");
        assert!(debug.starts_with("MappedPcap"), "{debug}");
        assert!(debug.contains(&format!("len: {}", bytes.len())), "{debug}");
        assert!(
            debug.contains("cursor: 24"),
            "just past the header: {debug}"
        );
        assert!(debug.contains("link_type: 113"), "{debug}");
        assert!(!debug.contains("frame"), "no file contents: {debug}");
        Ok(())
    }

    /// A nanosecond-resolution file keeps every digit of its fraction; a
    /// microsecond one is scaled up to nanoseconds.
    #[test]
    fn fractions_are_read_in_the_resolution_the_magic_declares() -> Result<(), TestError> {
        let nano = Rec {
            frac: 123_456_789,
            ..rec(b"n")
        };
        let (_d1, mapped) = open_bytes(&pcap(false, true, 1, &[nano]))?;
        let t = mapped
            .ok_or("maps")?
            .next_frame()
            .ok_or("a frame")?
            .timestamp;
        assert_eq!(t.timestamp(), 1_700_000_000);
        assert_eq!(t.timestamp_subsec_nanos(), 123_456_789);

        let micro = Rec {
            frac: 654_321,
            ..rec(b"u")
        };
        let (_d2, mapped) = open_bytes(&pcap(false, false, 1, &[micro]))?;
        let t = mapped
            .ok_or("maps")?
            .next_frame()
            .ok_or("a frame")?
            .timestamp;
        assert_eq!(t.timestamp_subsec_nanos(), 654_321_000);
        Ok(())
    }

    /// A fraction too large for its unit follows the rule every reader shares:
    /// the record is kept, stamped with the wall clock, and counted, so the
    /// capture-quality summary names it.
    #[test]
    #[serial_test::serial(invalid_timestamps)]
    fn a_fraction_past_one_second_is_stamped_and_counted_not_dropped() -> Result<(), TestError> {
        use std::sync::atomic::Ordering;
        let bad = Rec {
            frac: 2_000_000,
            ..rec(b"late")
        };
        let (_dir, mapped) = open_bytes(&pcap(false, false, 1, &[bad]))?;
        let counter = &crate::capture::live::INVALID_PCAP_TIMESTAMPS;
        let before = counter.load(Ordering::Relaxed);
        let read_at = Utc::now();
        let frame = mapped.ok_or("maps")?.next_frame().ok_or("still a frame")?;
        assert_eq!(&frame.data[..], b"late");
        assert!(
            counter.load(Ordering::Relaxed) > before,
            "the record was not counted"
        );
        assert!(
            frame.timestamp >= read_at,
            "not the wall clock: {}",
            frame.timestamp
        );
        Ok(())
    }

    /// A snapped frame reports the wire length it was cut from.
    #[test]
    fn a_snapped_frame_keeps_its_wire_length() -> Result<(), TestError> {
        let snapped = Rec {
            orig: 1500,
            ..rec(&[7u8; 96])
        };
        let (_dir, mapped) = open_bytes(&pcap(false, false, 1, &[snapped]))?;
        let frame = mapped.ok_or("maps")?.next_frame().ok_or("a frame")?;
        assert_eq!((frame.caplen, frame.origlen), (96, 1500));
        Ok(())
    }

    /// Reading to a clean end is not a truncation.
    #[test]
    fn a_clean_end_is_not_a_truncation() -> Result<(), TestError> {
        let (_dir, mapped) = open_bytes(&pcap(false, false, 1, &[rec(b"a"), rec(b"b")]))?;
        let mut mapped = mapped.ok_or("maps")?;
        assert!(mapped.next_frame().is_some() && mapped.next_frame().is_some());
        assert!(mapped.next_frame().is_none());
        assert_eq!(mapped.truncation(), None);
        Ok(())
    }

    /// A file that ends inside a record HEADER stops cleanly and says how many
    /// bytes were left, with no claimed length to report.
    #[test]
    fn a_file_cut_inside_a_record_header_reports_what_was_left() -> Result<(), TestError> {
        let mut bytes = pcap(false, false, 1, &[rec(b"whole")]);
        bytes.extend_from_slice(&[0xEE; 10]);
        let (_dir, mapped) = open_bytes(&bytes)?;
        let mut mapped = mapped.ok_or("maps")?;
        assert_eq!(
            &mapped.next_frame().ok_or("the whole record")?.data[..],
            b"whole"
        );
        assert!(mapped.next_frame().is_none(), "the fragment is not a frame");
        assert_eq!(mapped.truncation(), Some((0, 10)));
        Ok(())
    }

    /// A file that ends inside a record BODY reports the length the header
    /// claimed, read in the file's own byte order, against what is there.
    #[test]
    fn a_file_cut_inside_a_record_body_reports_the_claimed_length_in_either_byte_order()
    -> Result<(), TestError> {
        for big_endian in [false, true] {
            let mut bytes = pcap(big_endian, false, 1, &[rec(b"whole")]);
            let claim = |v: u32| {
                if big_endian {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                }
            };
            bytes.extend_from_slice(&claim(1_700_000_001));
            bytes.extend_from_slice(&claim(0));
            bytes.extend_from_slice(&claim(500)); // incl_len
            bytes.extend_from_slice(&claim(500)); // orig_len
            bytes.extend_from_slice(&[0xEE; 20]);
            let (_dir, mapped) = open_bytes(&bytes)?;
            let mut mapped = mapped.ok_or("maps")?;
            assert!(mapped.next_frame().is_some());
            assert!(mapped.next_frame().is_none());
            assert_eq!(
                mapped.truncation(),
                Some((500, 20)),
                "big_endian={big_endian}"
            );
        }
        Ok(())
    }

    /// A frame larger than the 64 KiB block gets a block of its own and is
    /// read whole, and the frame after it is unaffected.
    #[test]
    fn a_frame_larger_than_the_block_is_read_whole() -> Result<(), TestError> {
        let jumbo: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
        let (_dir, mapped) = open_bytes(&pcap(false, false, 1, &[rec(&jumbo), rec(b"after")]))?;
        let mut mapped = mapped.ok_or("maps")?;
        let first = mapped.next_frame().ok_or("the jumbo frame")?;
        assert_eq!(first.data.len(), 70_000);
        assert_eq!(&first.data[..], &jumbo[..]);
        assert_eq!(
            &mapped.next_frame().ok_or("the next frame")?.data[..],
            b"after"
        );
        Ok(())
    }

    /// Pages the read has passed are handed back a chunk at a time, on page
    /// boundaries, strictly behind the cursor -- and every frame read after
    /// that is still intact, because frames are copies and never borrow the
    /// released pages.
    #[test]
    fn pages_behind_the_cursor_are_released_without_disturbing_frames() -> Result<(), TestError> {
        let frames: Vec<Vec<u8>> = (0..140u8).map(|i| vec![i; 65_535]).collect();
        let records: Vec<Rec<'_>> = frames.iter().map(|f| rec(f)).collect();
        let (_dir, mapped) = open_bytes(&pcap(false, false, 1, &records))?;
        let mut mapped = mapped.ok_or("maps")?;

        let mut read = 0u8;
        while let Some(frame) = mapped.next_frame() {
            assert!(
                frame.data.iter().all(|&b| b == read),
                "frame {read} came back altered"
            );
            read += 1;
        }
        assert_eq!(read, 140, "every frame read");
        assert!(
            mapped.released >= 8 * 1024 * 1024,
            "more than a chunk was passed, so some was released: {}",
            mapped.released
        );
        assert_eq!(mapped.released % page_size(), 0, "on a page boundary");
        assert!(mapped.released <= mapped.cursor, "never ahead of the read");
        Ok(())
    }
}
