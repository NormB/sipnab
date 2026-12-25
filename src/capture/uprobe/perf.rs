// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Reading uprobe records through `perf_event_open` rather than `trace_pipe`.
//!
//! It needs `libc`, and so is gated on `native` rather than the whole module
//! being gated: `elf` and `record` are pure byte arithmetic and stay testable
//! in feature combinations that carry no `libc` at all.
//!
//! `trace_pipe` is a **text** interface: the kernel formats every field into
//! ASCII and userspace parses it back. That is fine for a measurement by hand
//! and unfit for a host under load, which is where this feature is meant to
//! run. Perf hands over the record's own bytes instead, and the layout to read
//! them with comes from the kernel itself (see [`crate::capture::uprobe::record`]).
//!
//! `libc` does not declare `perf_event_attr`, so it is declared here. That is
//! hand-written kernel ABI, which is worth being nervous about — but the kernel
//! validates `attr.size` against the layouts it knows and returns `E2BIG` when
//! the caller claims a size it does not understand, so a mismatch is loud
//! rather than a silent misread. [`crate::capture::uprobe::perf::PerfRing::open`] uses that: it offers the
//! sizes the ABI has actually had, newest first, and takes the first the
//! running kernel accepts.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};

/// `PERF_TYPE_TRACEPOINT`.
const PERF_TYPE_TRACEPOINT: u32 = 2;
/// `PERF_SAMPLE_RAW` — the tracepoint record's own bytes.
const PERF_SAMPLE_RAW: u64 = 1 << 10;
/// `PERF_RECORD_SAMPLE`.
const PERF_RECORD_SAMPLE: u32 = 9;
/// `PERF_RECORD_LOST` — the kernel dropped records because we read too slowly.
const PERF_RECORD_LOST: u32 = 2;

/// Published `perf_event_attr` sizes, newest first.
///
/// The kernel accepts a size it knows and rejects a larger one with `E2BIG`, so
/// offering these in order finds what the running kernel speaks without asking
/// its version.
const ATTR_SIZES: [u32; 5] = [136, 128, 112, 96, 64];

/// `perf_event_attr`, as much of it as sipnab sets.
///
/// Field order is kernel ABI and must not be reordered. `flags` is the
/// bitfield word. sipnab sets none of it: see [`crate::capture::uprobe::perf::PerfRing::open`] for why
/// `exclude_kernel` in particular must stay clear for a tracepoint.
#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    /// `PERF_TYPE_*`.
    type_: u32,
    /// Size of this struct, which is how the kernel detects a version skew.
    size: u32,
    /// For a tracepoint, the event id from `events/<group>/<name>/id`.
    config: u64,
    /// Sample every event.
    sample_period: u64,
    /// Which sample fields to include.
    sample_type: u64,
    /// Unused.
    read_format: u64,
    /// Bitfield word; see the struct docs.
    flags: u64,
    /// Wake a reader after this many events.
    wakeup_events: u32,
    /// Unused.
    bp_type: u32,
    /// Unused.
    config1: u64,
    /// Unused.
    config2: u64,
    /// Unused.
    branch_sample_type: u64,
    /// Unused.
    sample_regs_user: u64,
    /// Unused.
    sample_stack_user: u32,
    /// Unused.
    clockid: i32,
    /// Unused.
    sample_regs_intr: u64,
    /// Unused.
    aux_watermark: u32,
    /// Unused.
    sample_max_stack: u16,
    /// Unused.
    reserved_2: u16,
    /// Unused.
    aux_sample_size: u32,
    /// Unused.
    reserved_3: u32,
    /// Unused.
    sig_data: u64,
    /// Unused.
    config3: u64,
}

/// `PERF_EVENT_IOC_SET_FILTER`: `_IOW('$', 6, char *)`.
///
/// The generic `_IOW` encoding, which both architectures sipnab probes on
/// (x86_64 and aarch64) use: direction write in bits 30-31, the argument's
/// size in bits 16-29, the type `'$'` in bits 8-15, the number in bits 0-7.
const PERF_EVENT_IOC_SET_FILTER: u64 =
    (1 << 30) | ((std::mem::size_of::<*const libc::c_char>() as u64) << 16) | (0x24 << 8) | 6;

/// Set a tracepoint filter on a perf descriptor.
///
/// A filter written to `events/<group>/<name>/filter` governs only tracefs's
/// own ring buffer; perf applies the one set on its descriptor. Measured on a
/// 6.8 kernel: with the tracefs filter alone, all four bands delivered every
/// write and non-SIP writes still woke the reader.
fn set_filter(fd: std::os::fd::BorrowedFd<'_>, filter: &str) -> io::Result<()> {
    let filter = std::ffi::CString::new(filter)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a filter holds no NUL"))?;
    // SAFETY: `fd` is open for the call and `filter` is a NUL-terminated
    // string that outlives it; the kernel copies it. On libc: no crate here
    // has a safe form of this request.
    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            PERF_EVENT_IOC_SET_FILTER as _,
            filter.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `perf_event_mmap_page`, first two fields plus the head and tail this reads.
///
/// Only the offsets sipnab touches are named; the page is far larger.
const MMAP_DATA_HEAD: usize = 1024;
/// Byte offset of `data_tail` within `perf_event_mmap_page`.
const MMAP_DATA_TAIL: usize = 1032;

/// Whether a record whose header claims `size` bytes can be read and stepped
/// over, with `published` bytes between the tail and the head and a data
/// area of `data_size` bytes.
///
/// The kernel moves the head only past whole records, never laps unread data
/// on a writable mapping, and sizes a record to at least its eight-byte
/// header. A header that breaks any of these is malformed:
/// * under 8 bytes, the walk would never advance;
/// * past the head, the rest is not published and may be half-written;
/// * over the data area (the size is a `u16`, up to 64 KiB, and one page is
///   4 KiB on most hosts), a wrapped copy would read past the mapping.
fn record_is_walkable(size: usize, published: u64, data_size: usize) -> bool {
    size >= 8 && size <= data_size && (size as u64) <= published
}

/// One CPU's perf ring for a tracepoint.
pub struct PerfRing {
    /// The perf event, closed on drop.
    fd: OwnedFd,
    /// Base of the mapping: one metadata page followed by the data pages.
    base: *mut u8,
    /// Total mapped length, metadata page included.
    map_len: usize,
    /// Size of the data area, always a power of two.
    data_size: usize,
    /// Records the kernel dropped because this reader was too slow.
    lost: u64,
}

// SAFETY: the mapping is owned solely by this value; nothing else aliases it.
unsafe impl Send for PerfRing {}

impl PerfRing {
    /// Open and map one CPU's ring for tracepoint `event_id`.
    ///
    /// # Errors
    ///
    /// The syscall's own error, after trying each published `attr` size. A
    /// failure here is reported rather than downgraded: a capture that
    /// silently attached to nothing reads exactly like quiet traffic.
    pub fn open(event_id: u64, cpu: i32, data_pages: usize) -> io::Result<Self> {
        let mut last = io::Error::other("no attr size was attempted");
        for size in ATTR_SIZES {
            let mut attr = PerfEventAttr {
                type_: PERF_TYPE_TRACEPOINT,
                size,
                config: event_id,
                sample_period: 1,
                sample_type: PERF_SAMPLE_RAW,
                // Wake on every event: these are rare compared with packets,
                // and batching them would delay a dialog rather than save work.
                wakeup_events: 1,
                ..Default::default()
            };
            // No exclusion flags, and that is not an oversight. A uprobe is
            // placed on userspace code but the tracepoint FIRES IN KERNEL
            // CONTEXT, so `exclude_kernel` excludes the very event being asked
            // for. Setting it failed every open with EINTR, which reads as a
            // spurious interruption and is really the kernel refusing a request
            // for something that can never be sampled. An equivalent C program
            // setting no flags succeeded against the same tracepoint, which is
            // how the difference was found.
            attr.flags = 0;

            // Every argument is widened to `c_long` on purpose. `syscall` is
            // variadic and its wrapper reads each argument as a `long`; handing
            // it an `i32` leaves the upper half of that slot undefined, so the
            // kernel sees a garbage pid and cpu. Measured: passing `-1i32` here
            // failed with EINTR on every cpu, which reads as a spurious
            // interruption and is really a mis-marshaled argument.
            //
            // SAFETY: `attr` outlives the call; pid -1 with a cpu means
            // "every process on this cpu", which is what a library-wide uprobe
            // needs. On libc: rustix has no form of this call.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_perf_event_open,
                    std::ptr::addr_of!(attr) as libc::c_long,
                    -1 as libc::c_long,
                    libc::c_long::from(cpu),
                    -1 as libc::c_long,
                    0 as libc::c_long,
                )
            };
            if fd >= 0 {
                // SAFETY: the syscall returned a fresh descriptor we now own.
                let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
                return Self::map(fd, data_pages);
            }
            last = io::Error::last_os_error();
            // Anything but a size complaint will not be fixed by a smaller one.
            if last.raw_os_error() != Some(libc::E2BIG) {
                break;
            }
        }
        Err(last)
    }

    /// Map the ring: one metadata page plus `data_pages` (a power of two).
    fn map(fd: OwnedFd, data_pages: usize) -> io::Result<Self> {
        assert!(
            data_pages.is_power_of_two(),
            "the kernel requires a power-of-two data area"
        );
        let page = crate::capture::mapped::page_size();
        let map_len = page * (data_pages + 1);
        // SAFETY: a new shared mapping of the perf descriptor, at an address
        // the kernel chooses; the result is checked below. On libc: the kernel
        // writes into the mapping while it lives, so creating it, reading it
        // and unmapping it are unsafe in every library.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            base: base.cast::<u8>(),
            map_len,
            data_size: page * data_pages,
            lost: 0,
        })
    }

    /// Confine this ring to the records `filter` (tracefs filter syntax)
    /// admits, evaluated in the kernel before a record is written.
    ///
    /// # Errors
    ///
    /// The kernel's refusal of the filter.
    pub fn set_filter(&self, filter: &str) -> io::Result<()> {
        set_filter(self.fd.as_fd(), filter)
    }

    /// The perf descriptor, for waiting on several rings at once.
    ///
    /// A caller with one ring per cpu polls these rather than spinning: the
    /// probe fires only when the application writes, which on a quiet trunk is
    /// rarely.
    #[must_use]
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Records the kernel dropped because this reader fell behind.
    ///
    /// Surfaced rather than counted silently: a capture that lost evidence must
    /// be able to say so.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Read the metadata page's head pointer, with acquire ordering.
    ///
    /// The kernel's protocol (linux/perf_event.h, on `data_head`): "User-space
    /// reading the @data_head value should issue an smp_rmb(), after reading
    /// this value." The kernel writes a record's bytes and then publishes the
    /// new head; without the barrier a weakly ordered CPU (aarch64) may load
    /// those bytes before the head and see them half-written. An acquire load
    /// orders every later read of the data area after this one, which is what
    /// the barrier is for. Every head read goes through here.
    fn head(&self) -> u64 {
        // SAFETY: the metadata page is mapped, page-aligned and at least one
        // page long, so `data_head` at byte 1024 is in bounds and 8-aligned.
        // The kernel writes it concurrently; an atomic load is the access the
        // memory model allows for that.
        let head = unsafe { AtomicU64::from_ptr(self.base.add(MMAP_DATA_HEAD).cast::<u64>()) };
        head.load(Ordering::Acquire)
    }

    /// Read the tail pointer.
    fn tail(&self) -> u64 {
        // SAFETY: as `head`.
        unsafe { std::ptr::read_volatile(self.base.add(MMAP_DATA_TAIL).cast::<u64>()) }
    }

    /// Publish a new tail, telling the kernel the space is reusable.
    fn set_tail(&self, v: u64) {
        // SAFETY: as `head`. The fence orders our reads of the data area
        // before the kernel sees the space as free.
        unsafe {
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            std::ptr::write_volatile(self.base.add(MMAP_DATA_TAIL).cast::<u64>(), v);
        }
    }

    /// Copy `len` bytes out of the ring at `pos`, wrapping at the end.
    ///
    /// `None` when `len` is larger than the data area: such a copy would wrap
    /// more than once and read past the end of the mapping.
    fn copy_out(&self, pos: u64, len: usize) -> Option<Vec<u8>> {
        if len > self.data_size {
            return None;
        }
        let mut out = vec![0u8; len];
        let start = (pos as usize) & (self.data_size - 1);
        let first = len.min(self.data_size - start);
        // SAFETY: the data area begins one page in and is `data_size` long.
        // `start < data_size`, so the first copy of `first <= data_size -
        // start` bytes stays inside it; the second copies `len - first <=
        // data_size` bytes from its start, which the check above holds.
        unsafe {
            let data = self.base.add(self.map_len - self.data_size);
            std::ptr::copy_nonoverlapping(data.add(start), out.as_mut_ptr(), first);
            if first < len {
                std::ptr::copy_nonoverlapping(data, out.as_mut_ptr().add(first), len - first);
            }
        }
        Some(out)
    }

    /// Drain every record currently in the ring, handing each raw tracepoint
    /// payload to `on_record`.
    ///
    /// Returns how many records were delivered.
    pub fn drain<F: FnMut(&[u8])>(&mut self, mut on_record: F) -> usize {
        let head = self.head();
        let mut tail = self.tail();
        let mut seen = 0;

        while tail < head {
            let Some(hdr) = self.copy_out(tail, 8) else {
                break;
            };
            let ev_type = u32::from_le_bytes(hdr[0..4].try_into().unwrap_or_default());
            let size = u16::from_le_bytes(hdr[6..8].try_into().unwrap_or_default()) as usize;
            if !record_is_walkable(size, head - tail, self.data_size) {
                // Malformed: stop at this header, deliver nothing from it and
                // release nothing past it.
                break;
            }

            match ev_type {
                PERF_RECORD_SAMPLE => {
                    // PERF_SAMPLE_RAW: a u32 length, then that many bytes.
                    let body = self.copy_out(tail + 8, size - 8).unwrap_or_default();
                    if body.len() >= 4 {
                        let raw_len =
                            u32::from_le_bytes(body[0..4].try_into().unwrap_or_default()) as usize;
                        if let Some(raw) = body.get(4..4 + raw_len) {
                            on_record(raw);
                            seen += 1;
                        }
                    }
                }
                PERF_RECORD_LOST => {
                    // Body is { u64 id, u64 lost }.
                    let body = self.copy_out(tail + 8, size - 8).unwrap_or_default();
                    if body.len() >= 16 {
                        self.lost = self.lost.saturating_add(u64::from_le_bytes(
                            body[8..16].try_into().unwrap_or_default(),
                        ));
                    }
                }
                _ => {}
            }
            tail += size as u64;
        }

        self.set_tail(tail);
        seen
    }
}

impl Drop for PerfRing {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly what this value mapped.
        unsafe { libc::munmap(self.base.cast::<libc::c_void>(), self.map_len) };
    }
}

/// Read a probe's tracepoint id, which `perf_event_open` needs as its config.
///
/// # Errors
///
/// Propagates the read, and reports an unparsable id rather than defaulting to
/// zero — event id 0 is a real, different tracepoint.
pub fn event_id(tracefs: &std::path::Path, name: &str) -> io::Result<u64> {
    let path = tracefs.join(format!("events/uprobes/{name}/id"));
    let text = std::fs::read_to_string(path)?;
    text.trim()
        .parse::<u64>()
        .map_err(|e| io::Error::other(format!("tracepoint id for {name} is not a number: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// The kernel rejects an `attr.size` it does not know, so the list must be
    /// ordered newest first for the newest accepted size to win.
    #[test]
    fn attr_sizes_are_offered_newest_first() -> Result<(), TestError> {
        let mut sorted = ATTR_SIZES;
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(
            ATTR_SIZES, sorted,
            "a smaller size would win first otherwise"
        );
        Ok(())
    }

    /// The struct is kernel ABI; a Rust-side layout change would misread every
    /// field after it.
    #[test]
    fn the_attr_struct_is_at_least_as_large_as_the_sizes_offered() -> Result<(), TestError> {
        assert!(
            std::mem::size_of::<PerfEventAttr>() >= ATTR_SIZES[0] as usize,
            "claiming a size larger than the struct would hand the kernel a \
             pointer to memory this does not own"
        );
        Ok(())
    }

    #[test]
    fn an_unreadable_or_unparsable_id_is_an_error_not_a_zero() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        assert!(
            event_id(dir.path(), "absent").is_err(),
            "missing id is an error"
        );

        let d = dir.path().join("events/uprobes/bad");
        std::fs::create_dir_all(&d)?;
        std::fs::write(d.join("id"), "not-a-number")?;
        assert!(
            event_id(dir.path(), "bad").is_err(),
            "event id 0 is a real, different tracepoint; defaulting to it would \
             read someone else's events"
        );
        Ok(())
    }

    #[test]
    fn a_valid_id_is_read() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let d = dir.path().join("events/uprobes/good");
        std::fs::create_dir_all(&d)?;
        std::fs::write(d.join("id"), "1815\n")?;
        assert_eq!(event_id(dir.path(), "good")?, 1815);
        Ok(())
    }

    // ── The ring walk, over a file standing in for the kernel ────────────
    //
    // Opening a real ring needs CAP_PERFMON (or perf_event_paranoid <= -1) and
    // a live tracepoint, and neither exists where CI measures coverage. The
    // walk does not care: it reads `data_head`/`data_tail` at their ABI
    // offsets and records out of a power-of-two data area one page in, and a
    // regular file mapped the same way presents exactly that. Only the
    // kernel's half -- the producer -- is replaced; see `fake`.

    use super::fake;

    /// The one thing the reader is for: the tracepoint's own bytes, and no
    /// more of the record than the kernel said they occupy.
    #[test]
    fn a_sample_delivers_exactly_its_raw_payload() -> Result<(), TestError> {
        let records = fake::sample(b"INVITE sip:b@x SIP/2.0")?;
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        let n = ring.drain(|raw| got.push(raw.to_vec()));

        assert_eq!(n, 1, "one sample, one delivery");
        assert_eq!(got, vec![b"INVITE sip:b@x SIP/2.0".to_vec()]);
        assert!(
            records.len() > 8 + 4 + got[0].len(),
            "the fixture really does carry alignment padding past the payload, \
             so an equal length above proves the padding was cut"
        );
        Ok(())
    }

    /// Consumed space is handed back: the kernel may not reuse what `data_tail`
    /// does not cover, so a reader that forgot to publish it would stall the
    /// ring once it filled.
    #[test]
    fn draining_publishes_the_tail_up_to_the_head() -> Result<(), TestError> {
        let mut records = fake::sample(b"one")?;
        records.extend(fake::sample(b"two")?);
        let (mut ring, _file) = fake::ring(1, 0, &records)?;
        assert_eq!(ring.tail(), 0);

        ring.drain(|_| {});

        assert_eq!(
            ring.tail(),
            records.len() as u64,
            "everything read must be released to the kernel"
        );
        assert_eq!(ring.tail(), ring.head());
        Ok(())
    }

    #[test]
    fn records_are_delivered_in_ring_order() -> Result<(), TestError> {
        let mut records = Vec::new();
        for m in [&b"first"[..], b"second", b"third"] {
            records.extend(fake::sample(m)?);
        }
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        assert_eq!(ring.drain(|raw| got.push(raw.to_vec())), 3);
        assert_eq!(
            got,
            vec![b"first".to_vec(), b"second".to_vec(), b"third".to_vec()]
        );
        Ok(())
    }

    /// An empty ring is the common case on a quiet trunk. It must deliver
    /// nothing and must not move the tail.
    #[test]
    fn an_empty_ring_delivers_nothing() -> Result<(), TestError> {
        let (mut ring, _file) = fake::ring(1, 64, &[])?;
        let mut delivered = 0usize;
        assert_eq!(ring.drain(|_| delivered += 1), 0);
        assert_eq!(delivered, 0, "nothing was written");
        assert_eq!(ring.tail(), 64, "no record, no movement");
        Ok(())
    }

    /// `PERF_RECORD_LOST` is evidence that the capture has a hole in it. It is
    /// counted, summed across records, and never handed on as a payload.
    #[test]
    fn a_lost_record_is_counted_and_never_delivered() -> Result<(), TestError> {
        let mut records = fake::lost(0xABCD, 7)?;
        records.extend(fake::sample(b"after the gap")?);
        records.extend(fake::lost(0xABCD, 5)?);
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        let n = ring.drain(|raw| got.push(raw.to_vec()));

        assert_eq!(n, 1, "a lost record is not a record");
        assert_eq!(got, vec![b"after the gap".to_vec()]);
        assert_eq!(
            ring.lost(),
            12,
            "the COUNT field is summed, not the id and not the record count"
        );
        Ok(())
    }

    /// Record types this reader has no use for (mmap, comm, throttle, ...) are
    /// stepped over by their own size, or everything after them is lost.
    #[test]
    fn an_unknown_record_type_is_stepped_over() -> Result<(), TestError> {
        let mut records = fake::record(99, &[0xEE; 8])?;
        records.extend(fake::sample(b"still read")?);
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        assert_eq!(ring.drain(|raw| got.push(raw.to_vec())), 1);
        assert_eq!(got, vec![b"still read".to_vec()]);
        assert_eq!(ring.tail(), records.len() as u64);
        Ok(())
    }

    /// A header claiming fewer than its own eight bytes would never advance
    /// the walk, which would spin forever. It stops there instead, keeping
    /// everything before it and releasing nothing past it.
    #[test]
    fn a_record_too_short_to_advance_stops_the_walk_where_it_stands() -> Result<(), TestError> {
        let mut records = fake::sample(b"kept")?;
        let stuck_at = records.len() as u64;
        records.extend(fake::header(PERF_RECORD_SAMPLE, 0));
        records.extend(fake::sample(b"unreachable")?);
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        let n = ring.drain(|raw| got.push(raw.to_vec()));

        assert_eq!(n, 1);
        assert_eq!(got, vec![b"kept".to_vec()]);
        assert_eq!(
            ring.tail(),
            stuck_at,
            "the tail stops at the record it could not read"
        );
        Ok(())
    }

    /// A raw length larger than the record that carries it is refused rather
    /// than read past: the bytes beyond belong to the next record.
    #[test]
    fn a_raw_length_larger_than_its_record_is_not_delivered() -> Result<(), TestError> {
        let mut lying = fake::sample(b"abcd")?;
        lying[8..12].copy_from_slice(&1000u32.to_le_bytes());
        let mut records = lying;
        records.extend(fake::sample(b"next")?);
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        assert_eq!(ring.drain(|raw| got.push(raw.to_vec())), 1);
        assert_eq!(
            got,
            vec![b"next".to_vec()],
            "only the honest record arrives, and the walk carries on past the \
             lying one by its header size"
        );
        Ok(())
    }

    /// The kernel moves `data_head` only past whole records, so a header that
    /// claims more bytes than lie between the tail and the head is malformed.
    /// The bytes past the head are not published: they may be half-written or
    /// stale. The walk stops at that header, delivers nothing from it, and
    /// does not hand the unpublished space back to the kernel.
    #[test]
    fn a_record_longer_than_what_the_kernel_published_is_not_read() -> Result<(), TestError> {
        // A sample whose header claims 32 bytes, of which 16 are published.
        let mut short = fake::header(PERF_RECORD_SAMPLE, 32);
        short.extend_from_slice(&4u32.to_le_bytes());
        short.extend_from_slice(b"abcd");
        assert_eq!(short.len(), 16, "fixture: 16 bytes published");
        let (mut ring, _file) = fake::ring(1, 0, &short)?;

        let mut got = Vec::new();
        let n = ring.drain(|raw| got.push(raw.to_vec()));

        assert_eq!(n, 0, "a record that runs past the head is not delivered");
        assert!(got.is_empty(), "no bytes of it reach the caller: {got:?}");
        assert_eq!(
            ring.tail(),
            0,
            "the tail must not move past the head into space the kernel has not published"
        );
        Ok(())
    }

    /// Records before a malformed one are still delivered, and the tail stops
    /// exactly at the malformed header.
    #[test]
    fn records_before_an_over_long_header_are_kept() -> Result<(), TestError> {
        let mut records = fake::sample(b"kept")?;
        let stuck_at = records.len() as u64;
        records.extend(fake::header(PERF_RECORD_SAMPLE, 4000));
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        assert_eq!(
            ring.drain(|raw| got.push(raw.to_vec())),
            1,
            "only the whole record"
        );
        assert_eq!(
            got,
            vec![b"kept".to_vec()],
            "the record before is delivered"
        );
        assert_eq!(
            ring.tail(),
            stuck_at,
            "the tail stops at the over-long header"
        );
        Ok(())
    }

    /// A record length is a `u16` from the ring, so it can claim up to 64 KiB,
    /// and a one-page data area is 4 KiB on most hosts. A length larger than
    /// the data area would make the wrapped copy run past the end of the
    /// mapping. It is refused before any copy, even when the head (here
    /// corrupted to sit 64 KiB ahead) would cover it.
    #[test]
    fn a_record_longer_than_the_data_area_is_never_copied() -> Result<(), TestError> {
        use std::os::unix::fs::FileExt;
        let data_size = fake::page() as u64;
        let claimed: u16 = 0xFFF8;
        assert!(
            u64::from(claimed) > data_size,
            "fixture: the claim must exceed this host's {data_size}-byte data area"
        );
        let mut records = fake::header(PERF_RECORD_SAMPLE, claimed);
        records.extend_from_slice(&4u32.to_le_bytes());
        records.extend_from_slice(b"abcd");
        // Start near the end, so an unchecked copy wraps and runs on.
        let start = data_size - 8;
        let (mut ring, file) = fake::ring(1, start, &records)?;
        file.write_at(
            &(start + u64::from(claimed)).to_le_bytes(),
            MMAP_DATA_HEAD as u64,
        )
        .map_err(|e| format!("corrupt data_head: {e}"))?;

        let mut got = Vec::new();
        let n = ring.drain(|raw| got.push(raw.to_vec()));

        assert_eq!(n, 0, "nothing longer than the data area is delivered");
        assert!(got.is_empty(), "no bytes of it reach the caller");
        assert_eq!(
            ring.tail(),
            start,
            "the tail stops at the impossible header"
        );
        Ok(())
    }

    /// A record that ends exactly at the head is whole and is delivered: the
    /// bound is "no further than the head", not "short of it".
    #[test]
    fn a_record_ending_exactly_at_the_head_is_delivered() -> Result<(), TestError> {
        let records = fake::sample(b"exact")?;
        let (mut ring, _file) = fake::ring(1, 0, &records)?;
        assert_eq!(
            ring.head(),
            records.len() as u64,
            "fixture: head at the end"
        );

        let mut got = Vec::new();
        assert_eq!(
            ring.drain(|raw| got.push(raw.to_vec())),
            1,
            "the record is whole"
        );
        assert_eq!(got, vec![b"exact".to_vec()], "its payload, whole");
        assert_eq!(ring.tail(), ring.head(), "and its space is released");
        Ok(())
    }

    /// The walk rule at each of its edges: the smallest record, a record that
    /// fills exactly what is published, one byte past it, the whole data area
    /// and one byte over it.
    #[test]
    fn a_record_is_walkable_only_inside_the_published_bytes_and_the_data_area() {
        let data = 4096usize;
        let cases: [(usize, u64, bool, &str); 10] = [
            (8, 8, true, "the smallest record, exactly published"),
            (7, 64, false, "shorter than its own header"),
            (0, 64, false, "a zero size never advances"),
            (16, 16, true, "ends exactly at the head"),
            (24, 16, false, "runs past the head"),
            (16, 0, false, "nothing published"),
            (data, data as u64, true, "the whole data area"),
            (data + 8, u64::MAX, false, "larger than the data area"),
            (
                usize::from(u16::MAX),
                u64::MAX,
                false,
                "the largest u16 size",
            ),
            (
                64,
                u64::MAX,
                true,
                "a head far ahead does not shrink the bound",
            ),
        ];
        for (size, published, want, why) in cases {
            assert_eq!(
                record_is_walkable(size, published, data),
                want,
                "size {size}, published {published}, data {data}: {why}"
            );
        }
    }

    /// `copy_out` itself refuses a length larger than the data area, so no
    /// caller can make it read past the mapping; up to the whole area, and
    /// across the wrap, it copies.
    #[test]
    fn copy_out_refuses_more_than_the_data_area_and_copies_up_to_it() -> Result<(), TestError> {
        let data_size = fake::page();
        let (ring, _file) = fake::ring(1, 0, &[])?;
        assert!(
            ring.copy_out(0, data_size + 1).is_none(),
            "one byte over the data area is refused"
        );
        assert!(
            ring.copy_out(data_size as u64 - 1, usize::from(u16::MAX))
                .is_none(),
            "a u16-sized length from the last byte is refused"
        );
        assert_eq!(
            ring.copy_out(5, data_size).map(|v| v.len()),
            Some(data_size),
            "the whole data area, wrapped, is copied"
        );
        assert_eq!(
            ring.copy_out(0, 0),
            Some(Vec::new()),
            "an empty copy is an empty copy"
        );
        Ok(())
    }

    /// `data_head` must be read with acquire ordering, the kernel's documented
    /// protocol (linux/perf_event.h: "User-space reading the @data_head value
    /// should issue an smp_rmb(), after reading this value"). Without it a
    /// weakly ordered CPU (aarch64, the build host and a release target) may
    /// load record bytes from before the kernel finished writing them.
    ///
    /// Why this reads the source instead of observing the race: the writer is
    /// the kernel on another CPU, and the reordering is a hardware effect no
    /// test on a file-backed ring can drive; a test that passes with or
    /// without the barrier proves nothing. What can be held is that the one
    /// function every head read goes through keeps its acquire load, and that
    /// `drain` reads the head through it.
    #[test]
    fn the_head_is_read_with_acquire_ordering() {
        let src = include_str!("perf.rs");
        // The text of the function that starts with `sig`, or "" when the
        // file has no such function, which then fails the assertions below.
        let body = |sig: &str| -> &str {
            src.find(sig).map_or("", |start| {
                let rest = &src[start..];
                let end = rest.find("\n    }\n").unwrap_or(rest.len());
                &rest[..end]
            })
        };
        let head = body("    fn head(&self) -> u64 {");
        assert!(
            head.contains(".load(Ordering::Acquire)"),
            "PerfRing::head must load data_head with Ordering::Acquire:\n{head}"
        );
        assert!(
            !head.contains("read_volatile"),
            "a volatile read carries no ordering; head must not use one:\n{head}"
        );
        let drain = body("    pub fn drain<");
        assert!(
            drain.contains("let head = self.head();"),
            "drain must read the head through PerfRing::head:\n{drain}"
        );
    }

    /// The kernel writes a record across the end of the data area when that is
    /// where the head happens to be. Reading it must stitch the two halves, not
    /// return the bytes that happen to sit past the end of the mapping.
    #[test]
    fn a_record_that_wraps_the_end_of_the_ring_is_reassembled() -> Result<(), TestError> {
        let data_size = fake::page() as u64;
        let payload = b"INVITE sip:wrapped@x SIP/2.0 -- long enough to straddle";
        let records = fake::sample(payload)?;
        // Start 16 bytes before the end, so the header and the length fit and
        // the payload is split between the last bytes and the first.
        let start = data_size - 16;
        assert!(start + (records.len() as u64) > data_size, "must straddle");
        let (mut ring, _file) = fake::ring(1, start, &records)?;

        let mut got = Vec::new();
        assert_eq!(ring.drain(|raw| got.push(raw.to_vec())), 1);
        assert_eq!(got, vec![payload.to_vec()]);
        Ok(())
    }

    /// Positions are absolute and grow forever; only their low bits address
    /// the data area. A reader that indexed with the raw position would read
    /// outside the mapping after the first lap.
    #[test]
    fn positions_past_the_first_lap_address_the_same_ring() -> Result<(), TestError> {
        let data_size = fake::page() as u64;
        let records = fake::sample(b"third lap")?;
        let (mut ring, _file) = fake::ring(1, 3 * data_size + 40, &records)?;

        let mut got = Vec::new();
        assert_eq!(ring.drain(|raw| got.push(raw.to_vec())), 1);
        assert_eq!(got, vec![b"third lap".to_vec()]);
        assert_eq!(ring.tail(), 3 * data_size + 40 + records.len() as u64);
        Ok(())
    }

    /// The descriptor handed out for polling is the ring's own, not a copy or
    /// a stand-in: polling anything else would never wake.
    #[test]
    fn the_polling_descriptor_is_the_rings_own() -> Result<(), TestError> {
        let (ring, _file) = fake::ring(2, 0, &[])?;
        let dup = ring
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("a live descriptor duplicates: {e:?}"))?;
        let len = std::fs::File::from(dup)
            .metadata()
            .map_err(|e| format!("fstat: {e:?}"))?
            .len();
        assert_eq!(
            len as usize,
            fake::page() * 3,
            "the file the ring was mapped from: one metadata page, two data"
        );
        Ok(())
    }

    /// The kernel sizes the data area in pages and requires a power of two.
    /// Asked for anything else, mapping refuses rather than mapping a ring
    /// the index mask would read outside of.
    #[test]
    #[should_panic(expected = "power-of-two")]
    fn a_data_area_that_is_not_a_power_of_two_is_refused() {
        let file = tempfile::tempfile().unwrap();
        file.set_len((fake::page() * 4) as u64).unwrap();
        let _ = PerfRing::map(OwnedFd::from(file), 3);
    }

    /// A sample whose header claims no room for its own length field carries
    /// no payload. It is stepped over, not read as a zero-length payload.
    #[test]
    fn a_sample_too_short_to_carry_its_length_is_stepped_over() -> Result<(), TestError> {
        let mut records = fake::header(PERF_RECORD_SAMPLE, 8);
        records.extend(fake::sample(b"after")?);
        let (mut ring, _file) = fake::ring(1, 0, &records)?;

        let mut got = Vec::new();
        assert_eq!(ring.drain(|raw| got.push(raw.to_vec())), 1);
        assert_eq!(got, vec![b"after".to_vec()]);
        Ok(())
    }

    /// A mapping the kernel refuses is reported with its errno rather than
    /// handed back as a ring over memory that is not there. A read-only file
    /// cannot be mapped shared and writable, so the kernel refuses with EACCES.
    #[test]
    fn a_mapping_the_kernel_refuses_is_reported() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ring");
        std::fs::write(&path, vec![0u8; fake::page() * 2])?;
        let read_only = std::fs::File::open(&path)?;
        let err = match PerfRing::map(OwnedFd::from(read_only), 1) {
            Ok(_) => return Err("a read-only descriptor cannot back a writable shared map".into()),
            Err(e) => e,
        };
        assert_eq!(err.raw_os_error(), Some(libc::EACCES), "{err}");
        Ok(())
    }

    /// A filter written to `events/<group>/<name>/filter` governs tracefs's
    /// own buffer and nothing else: perf, which is how sipnab reads, applies
    /// only a filter set on its own descriptor. Without it every band
    /// delivered every write. A descriptor that is not a perf event must
    /// refuse the request with the kernel's error rather than report success.
    #[test]
    fn a_filter_is_set_on_the_descriptor_and_refused_by_a_non_perf_one() -> Result<(), TestError> {
        let file = tempfile::tempfile()?;
        let err = set_filter(file.as_fd(), "len > 0")
            .err()
            .ok_or("a regular file is not a perf event and cannot take a filter")?;
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ENOTTY),
            "the kernel's own refusal of the ioctl: {err}"
        );
        assert_eq!(
            PERF_EVENT_IOC_SET_FILTER, 0x4008_2406,
            "_IOW('$', 6, char *) on a 64-bit kernel"
        );
        Ok(())
    }

    /// An open the kernel refuses is reported as the syscall's OWN error, not
    /// the placeholder the loop starts from and not a success.
    ///
    /// `u64::MAX` is an event id no tracepoint carries, so this refuses on
    /// every host and at every privilege level: unprivileged it is refused by
    /// `perf_event_paranoid` (EACCES) before the id is looked at, and with
    /// privileges `perf_trace_init` finds no tracepoint of that type
    /// (EINVAL/ENOENT). Nothing is opened, so nothing is captured. The
    /// SUCCESS arm of `open` is the part no unprivileged test can reach.
    #[test]
    fn an_event_id_no_tracepoint_carries_is_refused_with_the_kernels_own_error()
    -> Result<(), TestError> {
        let err = match PerfRing::open(u64::MAX, 0, 1) {
            Ok(_) => return Err("no tracepoint has id u64::MAX".into()),
            Err(e) => e,
        };
        assert!(
            err.raw_os_error().is_some(),
            "the error must be the kernel's errno, not the loop's placeholder: {err}"
        );
        assert!(
            !err.to_string().contains("no attr size was attempted"),
            "{err}"
        );
        Ok(())
    }
}

/// A file standing in for the kernel's side of a perf ring, for tests.
///
/// The layout is the ABI the reader walks: a metadata page whose `data_head`
/// and `data_tail` sit at [`MMAP_DATA_HEAD`] and [`MMAP_DATA_TAIL`], then a
/// power-of-two data area of whole pages. Records are written the way the
/// kernel writes them -- an eight-byte header whose size covers the record,
/// padded to eight bytes -- and wrap at the end of the data area.
///
/// Visible to the rest of `uprobe` so the reader's tests can drive a whole
/// drain without a perf descriptor.
#[cfg(test)]
pub(super) mod fake {
    use super::*;
    use std::os::unix::fs::FileExt;

    /// Any error a fixture builder can fail with; `?` converts into it.
    pub(in crate::capture::uprobe) type TestError = Box<dyn std::error::Error>;

    /// This host's page size, which is what the data area is measured in.
    pub(in crate::capture::uprobe) fn page() -> usize {
        crate::capture::mapped::page_size()
    }

    /// A header of `ev_type` claiming `size` bytes in total.
    pub(in crate::capture::uprobe) fn header(ev_type: u32, size: u16) -> Vec<u8> {
        let mut h = Vec::with_capacity(8);
        h.extend_from_slice(&ev_type.to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes()); // misc
        h.extend_from_slice(&size.to_le_bytes());
        h
    }

    /// A record of `ev_type` carrying `body`, padded to eight bytes.
    pub(in crate::capture::uprobe) fn record(
        ev_type: u32,
        body: &[u8],
    ) -> Result<Vec<u8>, TestError> {
        let size = (8 + body.len()).next_multiple_of(8);
        let size16 =
            u16::try_from(size).map_err(|e| format!("fixture record of {size} bytes fits: {e}"))?;
        let mut r = header(ev_type, size16);
        r.extend_from_slice(body);
        r.resize(size, 0);
        Ok(r)
    }

    /// A `PERF_RECORD_SAMPLE` whose `PERF_SAMPLE_RAW` body is `raw`.
    pub(in crate::capture::uprobe) fn sample(raw: &[u8]) -> Result<Vec<u8>, TestError> {
        let mut body = u32::try_from(raw.len())
            .map_err(|e| format!("fixture payload of {} bytes fits: {e}", raw.len()))?
            .to_le_bytes()
            .to_vec();
        body.extend_from_slice(raw);
        record(PERF_RECORD_SAMPLE, &body)
    }

    /// A `PERF_RECORD_LOST`: `{ u64 id, u64 lost }`.
    pub(in crate::capture::uprobe) fn lost(id: u64, count: u64) -> Result<Vec<u8>, TestError> {
        let mut body = id.to_le_bytes().to_vec();
        body.extend_from_slice(&count.to_le_bytes());
        record(PERF_RECORD_LOST, &body)
    }

    /// A ring of `data_pages` holding `records` from absolute position `start`.
    ///
    /// Returns the file as well, still open, so a test can append more records
    /// after a first drain with [`append`].
    pub(in crate::capture::uprobe) fn ring(
        data_pages: usize,
        start: u64,
        records: &[u8],
    ) -> Result<(PerfRing, std::fs::File), TestError> {
        let file = tempfile::tempfile().map_err(|e| format!("an anonymous file: {e}"))?;
        file.set_len((page() * (data_pages + 1)) as u64)
            .map_err(|e| format!("size the file: {e}"))?;
        file.write_at(&start.to_le_bytes(), MMAP_DATA_TAIL as u64)
            .map_err(|e| format!("write data_tail: {e}"))?;
        file.write_at(&start.to_le_bytes(), MMAP_DATA_HEAD as u64)
            .map_err(|e| format!("write data_head: {e}"))?;
        let keep = file
            .try_clone()
            .map_err(|e| format!("a second handle: {e}"))?;
        append(&keep, data_pages, records)?;
        let ring = PerfRing::map(OwnedFd::from(file), data_pages)
            .map_err(|e| format!("map the file: {e}"))?;
        Ok((ring, keep))
    }

    /// Write `records` at the current head, wrapping, then advance the head --
    /// the producer's side of the protocol, in the order the kernel does it.
    pub(in crate::capture::uprobe) fn append(
        file: &std::fs::File,
        data_pages: usize,
        records: &[u8],
    ) -> Result<(), TestError> {
        let data_size = page() * data_pages;
        let mut head = [0u8; 8];
        file.read_exact_at(&mut head, MMAP_DATA_HEAD as u64)
            .map_err(|e| format!("read data_head: {e}"))?;
        let head = u64::from_le_bytes(head);
        let at = (head as usize) & (data_size - 1);
        let first = records.len().min(data_size - at);
        file.write_at(&records[..first], (page() + at) as u64)
            .map_err(|e| format!("write before the end: {e}"))?;
        file.write_at(&records[first..], page() as u64)
            .map_err(|e| format!("write the wrapped rest: {e}"))?;
        file.write_at(
            &(head + records.len() as u64).to_le_bytes(),
            MMAP_DATA_HEAD as u64,
        )
        .map_err(|e| format!("advance data_head: {e}"))?;
        Ok(())
    }
}
