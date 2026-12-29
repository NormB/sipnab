// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The frames of one capture file, read through a mapping when the file maps
//! and through libpcap when it does not. Shared by the single-threaded reader
//! in [`crate::capture::file`] and the `--cores` reader in [`crate::parallel`].

/// Where the reader's frames come from, and the reason there are two answers.
///
/// A mapped file hands out slices of one mapping that stay valid for as long as
/// any frame does. libpcap hands out a buffer it reuses on the very next call,
/// so a frame read that way must be copied before it can cross a channel. The
/// copy is the whole difference: it costs nothing on one core and 10.5% of
/// throughput on eight, because the price is the per-frame allocate-here /
/// free-there pair crossing the reader-to-worker boundary rather than the
/// `memcpy` itself. `docs/internals/zero-copy-payloads.md` records the same
/// effect one stage downstream.
///
/// Both arms yield the same [`crate::capture::mapped::MappedFrame`], so the
/// reader loops cannot tell them apart. The `--cores` reader in
/// [`crate::parallel`] and the single-threaded reader in
/// [`crate::capture::file`] both read through it.
pub(crate) enum Frames<'a> {
    /// The always-works arm. Owns the block that frames are copied into.
    Libpcap {
        /// The open capture. Borrowed rather than owned because the caller
        /// opened it and applied any BPF filter before this point.
        cap: &'a mut pcap::Capture<pcap::Offline>,
        /// Frames are cut from a shared block rather than allocated one at a
        /// time.
        ///
        /// `pkt.data.to_vec()` was one allocation per packet on the reader,
        /// freed later by whichever WORKER finished with it. mimalloc's
        /// cross-thread free path is atomic, so a 535k-packet capture paid it
        /// 535k times -- the largest single driver in the profile. Slicing from
        /// a block makes the allocation and its free amortize across every
        /// frame that shares it: at 64 KiB and ~240-byte frames that is ~270
        /// packets per allocation, so the cross-thread traffic falls by the
        /// same factor.
        ///
        /// 64 KiB deliberately, not larger. A block stays alive until the LAST
        /// slice cut from it drops, so an oversized block keeps a whole span of
        /// memory resident because one packet in it is still being processed.
        /// Bigger blocks buy fewer allocations and cost bounded-ness.
        block: bytes::BytesMut,
        /// libpcap's datalink number, read once at open so the reader loop does
        /// not ask per frame.
        link_type: i32,
    },
    /// The fast arm. Maps the file and reads records in place; see
    /// [`crate::capture::mapped`] for what it costs and what it declines.
    Mapped(Box<ReadAhead>),
}

/// The records of a mapped file, read [`Self::RECORDS`] at a time, so that one
/// containment scope serves them all.
///
/// A scope for each record is work on the one thread that reads the file for
/// every worker. Only the mapped arm reads ahead: its file is complete, while
/// libpcap may be reading a pipe, where a record read must not wait for the
/// next.
///
/// A reader that stops early (`--count`, `--duration`, a shutdown) drops the
/// records read ahead, at most one less than [`Self::RECORDS`].
pub(crate) struct ReadAhead {
    /// The mapped file, read up to the last record in `ready`.
    file: crate::capture::mapped::MappedPcap,
    /// Records read and not handed out yet, oldest first.
    ready: std::collections::VecDeque<crate::capture::mapped::MappedFrame>,
    /// What stopped the reading ahead. Reported after `ready`, where the
    /// record it stands for would have come.
    failed: Option<anyhow::Error>,
}

impl ReadAhead {
    /// How many records one scope reads.
    const RECORDS: usize = 64;

    /// `file`, with nothing read yet.
    fn new(file: crate::capture::mapped::MappedPcap) -> Box<Self> {
        Box::new(Self {
            file,
            ready: std::collections::VecDeque::with_capacity(Self::RECORDS),
            failed: None,
        })
    }

    /// The next record, `Ok(None)` at end of file.
    fn next_frame(&mut self) -> Result<Option<crate::capture::mapped::MappedFrame>, anyhow::Error> {
        if self.ready.is_empty() && self.failed.is_none() {
            self.failed = read_ahead(&mut self.ready, || self.file.next_frame()).err();
        }
        if let Some(frame) = self.ready.pop_front() {
            return Ok(Some(frame));
        }
        if let Some(e) = self.failed.take() {
            return Err(e);
        }
        // A file that ended mid-record stops the read AND says so, in
        // libpcap's own words, because the fallback path reports it and an
        // operator must not learn that a capture is complete from whichever
        // reader happened to open it.
        match self.file.truncation() {
            Some((wanted, got)) => Err(anyhow::anyhow!(
                "truncated dump file; tried to read {wanted} captured bytes, only got {got}"
            )),
            None => Ok(None),
        }
    }
}

/// Fill `ready` from `read` inside one containment scope, until it holds
/// [`ReadAhead::RECORDS`] or `read` has no more. When `read` panics, the
/// records read before stay in `ready`.
fn read_ahead(
    ready: &mut std::collections::VecDeque<crate::capture::mapped::MappedFrame>,
    mut read: impl FnMut() -> Option<crate::capture::mapped::MappedFrame>,
) -> Result<(), anyhow::Error> {
    contained_record(|| {
        while ready.len() < ReadAhead::RECORDS {
            let Some(frame) = read() else {
                break;
            };
            ready.push_back(frame);
        }
        Ok(())
    })
}

/// Read records so a panic in the reader becomes an error for this file
/// instead of ending the process (PANIC-ABORT-HOSTILE-INPUT). `read` is passed
/// in so a test can hand it one that panics: no real record is known to make
/// either reader panic.
fn contained_record<T>(
    read: impl FnOnce() -> Result<T, anyhow::Error>,
) -> Result<T, anyhow::Error> {
    crate::capture::contained("capture record", read)
        .unwrap_or_else(|message| Err(anyhow::anyhow!("the record reader panicked: {message}")))
}

impl<'a> Frames<'a> {
    /// Block size frames are copied into on the libpcap arm, matching the
    /// mapped reader's own so both arms amortize allocation the same way.
    const BLOCK: usize = 64 * 1024;

    /// Prefer the mapping, fall back to libpcap. `may_map` is false when a BPF
    /// filter is set, because applying it is libpcap's job.
    pub(crate) fn open(
        cap: &'a mut pcap::Capture<pcap::Offline>,
        path: &std::path::Path,
        may_map: bool,
    ) -> Self {
        if may_map {
            if let Some(mapped) = Self::try_map(path) {
                return mapped;
            }
        } else {
            // Said out loud: otherwise the only sign that the fast path was
            // skipped is the absence of the line below, and an absent log line
            // is indistinguishable from a log that was never wired up.
            tracing::debug!(
                "A BPF filter is set, so '{}' reads via libpcap, which applies it",
                crate::capture::archive::source_name(path)
            );
        }
        let link_type = cap.get_datalink().0;
        Frames::Libpcap {
            cap,
            block: bytes::BytesMut::with_capacity(Self::BLOCK),
            link_type,
        }
    }

    /// [`Self::open`], with a mapping of the file made in advance.
    ///
    /// A run that drops privileges maps its input while still privileged and
    /// hands the mapping here, so the read does not depend on opening the path
    /// again as the user it dropped to.
    pub(crate) fn open_premapped(
        cap: &'a mut pcap::Capture<pcap::Offline>,
        premapped: Option<crate::capture::mapped::MappedPcap>,
        path: &std::path::Path,
        may_map: bool,
    ) -> Self {
        match premapped {
            Some(mapped) if may_map => Frames::Mapped(ReadAhead::new(mapped)),
            _ => Self::open(cap, path, may_map),
        }
    }

    /// The mapped arm when `mapped` holds a mapping, made by the caller from a
    /// descriptor it already holds, else the libpcap arm. Opens nothing by
    /// path: the `-I` reader of a run that drops privileges reads a file
    /// opened before the drop, and its path may then lead nowhere, or, inside
    /// a new root, to a different file.
    pub(crate) fn from_mapping(
        cap: &'a mut pcap::Capture<pcap::Offline>,
        mapped: Option<crate::capture::mapped::MappedPcap>,
    ) -> Self {
        match mapped {
            Some(mapped) => Frames::Mapped(ReadAhead::new(mapped)),
            None => {
                let link_type = cap.get_datalink().0;
                Frames::Libpcap {
                    cap,
                    block: bytes::BytesMut::with_capacity(Self::BLOCK),
                    link_type,
                }
            }
        }
    }

    /// The mapped arm for `path`, or `None` when the file will not map and
    /// libpcap must read it.
    fn try_map(path: &std::path::Path) -> Option<Self> {
        // A file that will not map is the ordinary case for pcapng and
        // gzip, so this is debug-level rather than a warning.
        match crate::capture::mapped::MappedPcap::open(path) {
            Ok(Some(m)) => {
                tracing::debug!(
                    "Mapped '{}' for a copy-free read",
                    crate::capture::archive::source_name(path)
                );
                Some(Frames::Mapped(ReadAhead::new(m)))
            }
            Ok(None) => {
                tracing::debug!(
                    "'{}' cannot be mapped; reading via libpcap",
                    crate::capture::archive::source_name(path)
                );
                None
            }
            Err(e) => {
                tracing::debug!(
                    "Mapping '{}' failed ({e}); reading via libpcap",
                    crate::capture::archive::source_name(path)
                );
                None
            }
        }
    }

    /// This file's datalink number, whichever arm is reading it. Both must
    /// report the same value, or a frame would be decoded against one link type
    /// on the fast path and another on the fallback.
    pub(crate) fn link_type(&self) -> i32 {
        match self {
            Frames::Libpcap { link_type, .. } => *link_type,
            Frames::Mapped(m) => m.file.link_type(),
        }
    }

    /// The next frame, `Ok(None)` at end of file.
    ///
    /// A panic while reading the record stops this file with an error, as a
    /// broken record does, instead of ending the process
    /// (PANIC-ABORT-HOSTILE-INPUT).
    pub(crate) fn next(
        &mut self,
    ) -> Result<Option<crate::capture::mapped::MappedFrame>, anyhow::Error> {
        match self {
            Frames::Mapped(m) => m.next_frame(),
            Frames::Libpcap { cap, block, .. } => contained_record(|| match cap.next_packet() {
                Ok(pkt) => {
                    // NOT `n`: that name is already the SHARD COUNT in the
                    // caller, and shadowing it fed the frame length to
                    // `shard_for` -- a 236-byte frame indexed shard 236 of 2.
                    let frame_len = pkt.data.len();
                    // A frame larger than the block gets its own exact-sized
                    // one: `split_to` below must not outrun the capacity, and a
                    // jumbo frame should not force every later frame into a
                    // bigger block.
                    if block.capacity() < frame_len {
                        *block = bytes::BytesMut::with_capacity(Self::BLOCK.max(frame_len));
                    }
                    block.extend_from_slice(pkt.data);
                    // `split_to` hands back the bytes just written and leaves
                    // the remaining capacity in `block`, both views of ONE
                    // allocation.
                    let data = block.split_to(frame_len).freeze();
                    Ok(Some(crate::capture::mapped::MappedFrame {
                        timestamp: crate::capture::file::pcap_ts_to_chrono(pkt.header.ts),
                        data,
                        caplen: pkt.header.caplen as usize,
                        origlen: pkt.header.len as usize,
                    }))
                }
                Err(pcap::Error::NoMorePackets) => Ok(None),
                Err(e) => Err(anyhow::Error::new(e)),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// PANIC-ABORT-HOSTILE-INPUT: a record reader that panics is an error for
    /// this file, as a broken record is, and the process goes on. The panic
    /// comes from the reader handed in, because no real record is known to
    /// make either reader panic.
    #[cfg(feature = "native")]
    #[test]
    fn a_record_reader_that_panics_is_an_error_for_the_file() -> Result<(), TestError> {
        let before = crate::crash::contained_panics();
        let err = contained_record::<()>(|| panic!("hostile record probe"))
            .err()
            .ok_or("a panicking reader must be an error")?;
        assert!(
            err.to_string()
                .contains("the record reader panicked: hostile record probe"),
            "{err}"
        );
        assert!(
            crate::crash::contained_panics() > before,
            "the panic is counted"
        );
        Ok(())
    }

    /// A mapped file is read many records to a scope. When one of them
    /// panics, the records before it still come out, in order, and only then
    /// the error.
    #[cfg(feature = "native")]
    #[test]
    fn records_read_before_a_panic_come_out_before_the_error() -> Result<(), TestError> {
        let path = std::path::Path::new("tests/fixtures/sip_call.pcap");
        let open = || -> Result<_, TestError> {
            crate::capture::mapped::MappedPcap::open(path)?.ok_or("the fixture maps".into())
        };
        let mut source = open()?;
        let mut frames = ReadAhead::new(open()?);
        let mut left = 3;
        frames.failed = read_ahead(&mut frames.ready, || {
            assert!(left > 0, "hostile fourth record");
            left -= 1;
            source.next_frame()
        })
        .err();

        let mut plain = open()?;
        for n in 0..3 {
            let (got, want) = (frames.next_frame()?, plain.next_frame());
            assert_eq!(
                got.ok_or("a record")?.data,
                want.ok_or("the fixture has more")?.data,
                "record {n}"
            );
        }
        let err = frames.next_frame().err().ok_or("the fourth panicked")?;
        assert!(err.to_string().contains("hostile fourth record"), "{err}");
        Ok(())
    }

    /// A file of more records than one scope reads comes out whole and in
    /// order, and its cut last record is reported after the last whole one.
    #[test]
    fn a_long_cut_file_gives_every_record_and_then_the_cut() -> Result<(), TestError> {
        let records = 2 * ReadAhead::RECORDS + 3;
        // Little-endian classic pcap, microseconds, Ethernet.
        let mut bytes = Vec::new();
        for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65_535, 1] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        for n in 0..=u32::try_from(records)? {
            for word in [1_700_000_000, 0, 4, 4, n] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
        }
        bytes.truncate(bytes.len() - 2);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cut.pcap");
        std::fs::write(&path, bytes)?;

        let mapped = crate::capture::mapped::MappedPcap::open(&path)?.ok_or("it maps")?;
        let mut frames = ReadAhead::new(mapped);
        for n in 0..u32::try_from(records)? {
            let frame = frames.next_frame()?.ok_or("a record")?;
            assert_eq!(frame.data[..], n.to_le_bytes(), "record {n}");
        }
        let err = frames.next_frame().err().ok_or("the last record is cut")?;
        assert!(err.to_string().contains("truncated dump file"), "{err}");
        Ok(())
    }
}
