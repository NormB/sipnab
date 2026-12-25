// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Shared helpers for the test suite: fixtures and builders.
//!
//! Shared across modules, and only compiled in test builds.

use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Write `contents` to `path` as a secret file: mode 0600, which
/// `crate::secret_files::read_private` reads. `std::fs::write` leaves the
/// umask's mode, 0644 under the usual 022, which it refuses.
///
/// # Errors
///
/// The write or the `chmod` fails.
pub fn write_private(path: &std::path::Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// A descriptor opened with `O_PATH`: it names a file, and every call that
/// needs an open file (`poll`, `setsockopt`) answers for it as for a closed
/// one. Unlike the number of a closed descriptor, no other thread can take it.
///
/// # Errors
///
/// `/` does not open.
#[cfg(all(target_os = "linux", feature = "native"))]
pub fn o_path_fd() -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open("/")
}

/// Make a FIFO at `path` with `mode`, less the umask's bits.
///
/// The one `mkfifo` call of the unit tests, on libc because rustix has none
/// for macOS.
///
/// # Errors
///
/// `path` holds a NUL, or `mkfifo(3)` fails.
#[cfg(all(unix, any(feature = "native", feature = "tls")))]
pub fn mkfifo(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is a NUL-terminated path that outlives the call, which
    // only reads it.
    if unsafe { libc::mkfifo(path.as_ptr(), mode as libc::mode_t) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// One UDP datagram from `src` to `dst` as the parser hands it on, captured
/// off the wire at the Unix epoch.
#[must_use]
pub fn udp_parsed(
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    payload: &[u8],
) -> crate::capture::parse::ParsedPacket {
    crate::capture::parse::ParsedPacket {
        frame_bytes: None,
        frame: None,
        timestamp: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        src_addr: src.ip(),
        dst_addr: dst.ip(),
        src_port: src.port(),
        dst_port: dst.port(),
        transport: crate::net::TransportProto::Udp,
        payload: payload.to_vec().into(),
        ip_id: None,
        tcp_seq: None,
        tcp_flags: None,
        fragment_offset: None,
        more_fragments: false,
        ip_protocol: 17,
        dscp: None,
        input_origin: crate::capture::parse::InputOrigin::Wire,
        hep: None,
    }
}

/// Build raw SIP bytes from a request/status line, header lines, and an optional body.
///
/// Each header line gets `\r\n` appended; the blank line separator between
/// headers and body is added automatically.
pub fn build_sip_message(first_line: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(first_line.as_bytes());
    msg.extend_from_slice(b"\r\n");
    for h in headers {
        msg.extend_from_slice(h.as_bytes());
        msg.extend_from_slice(b"\r\n");
    }
    msg.extend_from_slice(b"\r\n");
    msg.extend_from_slice(body);
    msg
}

/// An INVITE carrying an SDP offer and the 200 OK carrying its answer, both
/// for `call_id`, parsed: the fixture the surfaces that label a message
/// `(SDP)` are tested with. RFC 5737 addresses, `example.com` hosts.
///
/// # Errors
///
/// Either message failing to parse, which would be a defect in the parser.
pub fn sdp_offer_and_answer(
    call_id: &str,
) -> Result<(crate::sip::SipMessage, crate::sip::SipMessage), String> {
    let sdp = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n\
                t=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
    let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap_or_default();
    let (a, b): (std::net::IpAddr, std::net::IpAddr) =
        ([192, 0, 2, 1].into(), [192, 0, 2, 2].into());
    let call = format!("Call-ID: {call_id}");
    let parse = |first: &str, to: &str, ts| {
        let raw = build_sip_message(
            first,
            &[
                "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-sdp",
                "From: <sip:a@example.com>;tag=1",
                to,
                &call,
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
            ],
            sdp,
        );
        crate::sip::parser::parse_sip(&raw, ts, a, b, 5060, 5060, crate::net::TransportProto::Udp)
    };
    match (
        parse(
            "INVITE sip:b@example.com SIP/2.0",
            "To: <sip:b@example.com>",
            ts,
        ),
        parse(
            "SIP/2.0 200 OK",
            "To: <sip:b@example.com>;tag=2",
            ts + chrono::TimeDelta::milliseconds(500),
        ),
    ) {
        (Ok(offer), Ok(answer)) => Ok((offer, answer)),
        (offer, answer) => Err(format!(
            "the fixed SDP fixture must parse: {offer:?} {answer:?}"
        )),
    }
}

/// A whole answered call for `call_id`, parsed, 100 ms apart: an INVITE and
/// its 200 each carrying SDP, a 100 and a 180 between them, the ACK, a BYE and
/// the BYE's 200. Seven messages, two with SDP. RFC 5737 addresses,
/// `example.com` hosts.
///
/// # Errors
///
/// A message failing to parse, which would be a defect in the parser.
pub fn sdp_call(call_id: &str) -> Result<Vec<crate::sip::SipMessage>, String> {
    let offer = b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n\
                  t=0 0\r\nm=audio 16384 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
    let answer = b"v=0\r\no=- 2 2 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\n\
                   t=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
    let t0 = chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap_or_default();
    let (a, b): (std::net::IpAddr, std::net::IpAddr) =
        ([192, 0, 2, 1].into(), [192, 0, 2, 2].into());
    let call = format!("Call-ID: {call_id}");
    /// First line, branch, To tag, CSeq, body, sent by the caller.
    type Step<'a> = (&'a str, &'a str, &'a str, &'a str, &'a [u8], bool);
    let plan: [Step<'_>; 7] = [
        (
            "INVITE sip:b@example.com SIP/2.0",
            "i",
            "",
            "1 INVITE",
            offer,
            true,
        ),
        ("SIP/2.0 100 Trying", "i", "", "1 INVITE", b"", false),
        ("SIP/2.0 180 Ringing", "i", ";tag=2", "1 INVITE", b"", false),
        ("SIP/2.0 200 OK", "i", ";tag=2", "1 INVITE", answer, false),
        (
            "ACK sip:b@example.com SIP/2.0",
            "a",
            ";tag=2",
            "1 ACK",
            b"",
            true,
        ),
        (
            "BYE sip:b@example.com SIP/2.0",
            "b",
            ";tag=2",
            "2 BYE",
            b"",
            true,
        ),
        ("SIP/2.0 200 OK", "b", ";tag=2", "2 BYE", b"", false),
    ];
    let mut out = Vec::with_capacity(plan.len());
    for (n, (first, branch, tag, cseq, body, caller)) in plan.into_iter().enumerate() {
        let via = format!("Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-{branch}");
        let to = format!("To: <sip:b@example.com>{tag}");
        let cseq = format!("CSeq: {cseq}");
        let mut headers = vec![
            via.as_str(),
            "From: <sip:a@example.com>;tag=1",
            to.as_str(),
            call.as_str(),
            cseq.as_str(),
        ];
        if !body.is_empty() {
            headers.push("Content-Type: application/sdp");
        }
        let raw = build_sip_message(first, &headers, body);
        let (src, dst) = if caller { (a, b) } else { (b, a) };
        let at = t0 + chrono::TimeDelta::milliseconds(100 * i64::try_from(n).unwrap_or(0));
        let msg = crate::sip::parser::parse_sip(
            &raw,
            at,
            src,
            dst,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("fixture message {n} of {call_id} must parse: {e:?}"))?;
        out.push(msg);
    }
    Ok(out)
}

/// Start recording, from nothing, every CSeq and SDP parse on this thread.
pub fn clear_parses() {
    crate::sip::message::PARSES.with(|p| *p.borrow_mut() = Some(Default::default()));
}

/// Since [`clear_parses`]: the most parses of one message's CSeq, the most
/// of one message's SDP, and how many messages had either read. All zero
/// when this thread is not recording.
pub fn worst_parses() -> (u32, u32, usize) {
    crate::sip::message::PARSES.with(|p| {
        let p = p.borrow();
        let Some(p) = p.as_ref() else {
            return (0, 0, 0);
        };
        (
            p.values().map(|c| c.0).max().unwrap_or(0),
            p.values().map(|c| c.1).max().unwrap_or(0),
            p.len(),
        )
    })
}

/// When [`call_read_out_of_order`]'s call opens: 2023-11-14T22:13:20Z.
pub const OUT_OF_ORDER_T0: i64 = 1_700_000_000;

/// A completed INVITE call from `src` for `call_id`, fed to a store in the
/// order a reader takes an `-I` set whose files overlap in time: INVITE at
/// [`OUT_OF_ORDER_T0`], 200 OK at +100 ms, ACK at +200 ms, BYE at +2,505 ms
/// (the newest message), then the BYE's 200 OK stamped +905 ms, read last.
///
/// So the dialog's `created_at` is T0, its `latest_message_at` T0 + 2.505 s,
/// and its `updated_at`, the last message read, T0 + 0.905 s. Returns the
/// store and the message read last. RFC 5737 addresses, `example.com` hosts.
///
/// # Errors
///
/// A message failing to parse, which would be a defect in the parser.
pub fn call_read_out_of_order(
    call_id: &str,
    src: std::net::IpAddr,
) -> Result<
    (
        crate::sip::dialog_store::DialogStore,
        crate::sip::SipMessage,
    ),
    String,
> {
    let messages = out_of_order_messages(call_id, src)?;
    let last = messages.last().cloned().ok_or("the call has messages")?;
    let mut store = crate::sip::dialog_store::DialogStore::new(100, false);
    for msg in messages {
        store.process_message(msg);
    }
    Ok((store, last))
}

/// The five messages of [`call_read_out_of_order`], in the order it reads
/// them.
///
/// # Errors
///
/// A message failing to parse, which would be a defect in the parser.
pub fn out_of_order_messages(
    call_id: &str,
    src: std::net::IpAddr,
) -> Result<Vec<crate::sip::SipMessage>, String> {
    let t0 = chrono::DateTime::from_timestamp(OUT_OF_ORDER_T0, 0).unwrap_or_default();
    let dst: std::net::IpAddr = [198, 51, 100, 7].into();
    let call = format!("Call-ID: {call_id}");
    let parse = |first: &str, cseq: &str, branch: &str, to_tag: bool, ms: i64| {
        let to = if to_tag {
            "To: <sip:+15550100@example.com>;tag=callee"
        } else {
            "To: <sip:+15550100@example.com>"
        };
        let via = format!("Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-{branch}");
        let raw = build_sip_message(
            first,
            &[
                &via,
                "From: <sip:caller@example.com>;tag=caller",
                to,
                &call,
                &format!("CSeq: {cseq}"),
                "Content-Length: 0",
            ],
            b"",
        );
        let request = !first.starts_with("SIP/2.0");
        let (from, to) = if request { (src, dst) } else { (dst, src) };
        crate::sip::parser::parse_sip(
            &raw,
            t0 + chrono::TimeDelta::milliseconds(ms),
            from,
            to,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("{first} must parse: {e:?}"))
    };
    let invite = "INVITE sip:+15550100@example.com SIP/2.0";
    Ok(vec![
        parse(invite, "1 INVITE", "inv", false, 0)?,
        parse("SIP/2.0 200 OK", "1 INVITE", "inv", true, 100)?,
        parse(
            "ACK sip:+15550100@example.com SIP/2.0",
            "1 ACK",
            "ack",
            true,
            200,
        )?,
        parse(
            "BYE sip:+15550100@example.com SIP/2.0",
            "2 BYE",
            "bye",
            true,
            2505,
        )?,
        parse("SIP/2.0 200 OK", "2 BYE", "bye", true, 905)?,
    ])
}

/// [`out_of_order_messages`], then a copy of its INVITE stamped 500 ms
/// before the INVITE, read last: the call as one store reads two captures of
/// it whose second one began earlier, at another hop.
///
/// So the dialog's `created_at` is [`OUT_OF_ORDER_T0`], its
/// `earliest_message_at` T0 - 0.5 s, its `latest_message_at` T0 + 2.505 s
/// (3.005 s apart), and its `updated_at`, the copy read last, T0 - 0.5 s.
///
/// # Errors
///
/// A message failing to parse, which would be a defect in the parser.
pub fn late_start_messages(call_id: &str) -> Result<Vec<crate::sip::SipMessage>, String> {
    let mut messages = out_of_order_messages(call_id, [192, 0, 2, 1].into())?;
    let mut copy = messages.first().cloned().ok_or("the call has an INVITE")?;
    copy.timestamp -= chrono::TimeDelta::milliseconds(500);
    messages.push(copy);
    Ok(messages)
}

/// A classic little-endian Ethernet pcap holding one record that captured
/// `caplen` of the `origlen` bytes that crossed the wire -- a snapped frame
/// when `caplen` is the smaller -- filled with `0xAB`.
///
/// Built by hand so the record's two lengths are whatever the caller says:
/// every writer in the tree stamps both from the bytes it is handed, so none of
/// them can produce the frame a snaplen does.
pub fn one_record_pcap(caplen: u32, origlen: u32) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // microsecond magic
    f.extend_from_slice(&2u16.to_le_bytes()); // version major
    f.extend_from_slice(&4u16.to_le_bytes()); // version minor
    f.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    f.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    f.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
    f.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    f.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // ts_sec
    f.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
    f.extend_from_slice(&caplen.to_le_bytes());
    f.extend_from_slice(&origlen.to_le_bytes());
    f.extend(std::iter::repeat_n(0xabu8, caplen as usize));
    f
}

/// The HEP copy of one INVITE, as a proxy sends it, in a classic pcap.
///
/// The OUTER frame is one Ethernet/IPv4/UDP datagram on loopback,
/// 127.0.0.1:40000 -> 127.0.0.1:9063, stamped `1_700_000_000` seconds. The
/// INNER message, encoded by the production HEP encoder, is the INVITE
/// `call_id` from 10.1.0.1:5060 to 10.2.0.1:5060, stamped `hep_time`. Read
/// without `--hep-parse` the frame holds no SIP at all (its payload starts
/// `HEP3`); unwrapped, it is one dialog with the inner addresses and the HEP
/// time, so a test can tell which of the two a reader used.
#[cfg(feature = "hep")]
pub fn hep_invite_pcap(call_id: &str, hep_time: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    use crate::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3};
    let invite = build_sip_message(
        "INVITE sip:bob@example.com SIP/2.0",
        &[
            "Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKhepcopy",
            "Max-Forwards: 70",
            "From: Alice <sip:alice@example.com>;tag=hepcopy",
            "To: <sip:bob@example.com>",
            &format!("Call-ID: {call_id}"),
            "CSeq: 1 INVITE",
            "Content-Length: 0",
        ],
        b"",
    );
    let inner = HepEndpoint {
        src_addr: [10, 1, 0, 1].into(),
        dst_addr: [10, 2, 0, 1].into(),
        src_port: 5060,
        dst_port: 5060,
        transport: crate::net::TransportProto::Udp,
    };
    let hep = build_hep_v3(&inner, hep_time, HepProtocol::Sip, 1, None, &invite);

    // IPv4 header with its checksum, then UDP (checksum 0 = not computed).
    let udp_len = 8 + hep.len();
    let total_len = 20 + udp_len;
    let mut ip = Vec::with_capacity(20);
    ip.extend_from_slice(&[0x45, 0x00]);
    ip.extend_from_slice(&(total_len as u16).to_be_bytes());
    ip.extend_from_slice(&[0x00, 0x00, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    ip.extend_from_slice(&[127, 0, 0, 1]);
    ip.extend_from_slice(&[127, 0, 0, 1]);
    let mut sum: u32 = ip
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let mut frame = Vec::with_capacity(14 + total_len);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&40_000u16.to_be_bytes());
    frame.extend_from_slice(&9_063u16.to_be_bytes());
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&hep);

    let mut f = Vec::new();
    f.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // microsecond magic
    f.extend_from_slice(&2u16.to_le_bytes()); // version major
    f.extend_from_slice(&4u16.to_le_bytes()); // version minor
    f.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    f.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    f.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
    f.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    f.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // ts_sec
    f.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
    f.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    f.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    f.extend_from_slice(&frame);
    f
}

/// Keep one more dispatcher registered for the rest of the process.
///
/// tracing-core registers a call site the first time any thread reaches it,
/// and caches the combined interest of every registered dispatcher. While only
/// one dispatcher is registered it takes a shortcut and asks only the
/// registering thread's own default instead. A test thread with no subscriber
/// answers "never", and the call site then stays silent for every thread
/// until the cache is rebuilt. A capture running at that moment, whose
/// dispatcher was the only one, loses the event: that is how
/// `a_relay_that_is_down_is_reported_once_not_once_per_stream` lost its
/// closing line in CI. Rebuilding once at the start of a capture does not
/// cover a call site first reached after it.
///
/// The shortcut is decided when a dispatcher registers, from how many are
/// registered then. With this one alive, every capture registers as the
/// second or later, so the shortcut is off for as long as any capture runs,
/// and a call site's interest always includes the capture's own answer. A
/// `NoSubscriber` wants nothing, so it records nothing and changes no
/// answer. `capture_logs_sees_a_call_site_another_thread_registered_first`
/// below fails without it.
#[cfg(feature = "native")]
fn keep_the_single_dispatcher_shortcut_off() {
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
}

/// Run `f` under a subscriber that records every event at `level` or above,
/// and return what it wrote, without ANSI colors.
///
/// The one place a unit test installs a subscriber
/// (`tests/log_capture_hygiene_test.rs` holds that). `with_default` covers
/// this thread only, while `tracing` caches per call site, for the whole
/// process, whether anyone wants its events. See
/// `keep_the_single_dispatcher_shortcut_off` for how another test thread
/// could leave "nobody" cached and hide an event from this capture. The cache
/// is also rebuilt once this subscriber is in place, which clears a "never"
/// cached before the capture began.
#[cfg(feature = "native")]
pub fn capture_logs(level: tracing::Level, f: impl FnOnce()) -> String {
    keep_the_single_dispatcher_shortcut_off();
    use parking_lot::Mutex;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
        type Writer = Buf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let buf = Buf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(buf.clone())
        // The rule for every fmt builder in src (tests/closed_stderr_test.rs):
        // a line it cannot write is dropped, never reported with eprintln!.
        .log_internal_errors(false)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f();
    });
    let bytes = buf.0.lock().clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A deterministic pause inside a capture read, for tests.
///
/// Used by the `find_in_captures` sweep and by the capture comparison.
///
/// The reader asks its stop check before every packet; this counts those
/// looks and, on the chosen one, records that the reader reached it and waits
/// until the test releases it. A test therefore knows the read is held mid-file
/// without sleeping and hoping. It also carries a clock offset the job adds to
/// its elapsed time, so a test can move a sweep past its deadline without
/// waiting one out. The wait is bounded by [`TestHold::LIVENESS`], so a test
/// that forgets to release cannot leave a thread behind.
#[derive(Debug)]
pub struct TestHold {
    /// The look to stop at, counted from 1.
    at: u64,
    /// Looks so far.
    looks: AtomicU64,
    /// Milliseconds added to the job's elapsed time.
    skew_ms: AtomicU64,
    /// (reached, released).
    state: Mutex<(bool, bool)>,
    /// Signals both transitions.
    changed: parking_lot::Condvar,
}

impl TestHold {
    /// The longest a hold waits for its release, and a test for its arrival.
    /// A liveness bound, not a timing assumption: the paths it bounds take
    /// milliseconds, and it only expires when something is stuck.
    pub const LIVENESS: Duration = Duration::from_secs(30);

    /// A hold at the reader's `at`-th look, counted from 1.
    pub fn at_look(at: u64) -> Arc<Self> {
        Arc::new(Self {
            at,
            looks: AtomicU64::new(0),
            skew_ms: AtomicU64::new(0),
            state: Mutex::new((false, false)),
            changed: parking_lot::Condvar::new(),
        })
    }

    /// One look by the reader. Blocks on the chosen look until released.
    pub fn look(&self) {
        if self.looks.fetch_add(1, Ordering::Relaxed) + 1 != self.at {
            return;
        }
        let mut state = self.state.lock();
        state.0 = true;
        self.changed.notify_all();
        let until = Instant::now() + Self::LIVENESS;
        while !state.1 {
            if self.changed.wait_until(&mut state, until).timed_out() {
                break;
            }
        }
    }

    /// Wait until the reader is held, up to [`Self::LIVENESS`]. True when it is.
    pub fn wait_reached(&self) -> bool {
        let mut state = self.state.lock();
        let until = Instant::now() + Self::LIVENESS;
        while !state.0 {
            if self.changed.wait_until(&mut state, until).timed_out() {
                break;
            }
        }
        state.0
    }

    /// Move the held job's clock forward by `ms`.
    pub fn advance_clock_ms(&self, ms: u64) {
        self.skew_ms.fetch_add(ms, Ordering::Relaxed);
    }

    /// The offset [`Self::advance_clock_ms`] added.
    pub fn clock_skew_ms(&self) -> u64 {
        self.skew_ms.load(Ordering::Relaxed)
    }

    /// Let the held reader go on.
    pub fn release(&self) {
        self.state.lock().1 = true;
        self.changed.notify_all();
    }
}

/// An Ethernet/IPv4/UDP frame from 192.0.2.10:5060 to 192.0.2.20:5060
/// carrying `payload`, as a captured packet stamped 1,700,000,000 s after the
/// Unix epoch.
///
/// # Errors
///
/// A payload too long for one IPv4 datagram.
pub fn udp_packet(payload: &[u8]) -> Result<crate::capture::Packet, String> {
    let udp_len = 8 + payload.len();
    let total = u16::try_from(20 + udp_len).map_err(|e| format!("datagram length: {e}"))?;
    let mut f = vec![0u8; 12];
    f.extend_from_slice(&[0x08, 0x00]);
    let mut ip = vec![
        0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 10, 192, 0, 2, 20,
    ];
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    let sum = ip
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum::<u32>();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum =
        !u16::try_from((folded & 0xffff) + (folded >> 16)).map_err(|e| format!("checksum: {e}"))?;
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&5060u16.to_be_bytes());
    f.extend_from_slice(&5060u16.to_be_bytes());
    f.extend_from_slice(
        &u16::try_from(udp_len)
            .map_err(|e| format!("UDP length: {e}"))?
            .to_be_bytes(),
    );
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    Ok(crate::capture::Packet {
        timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("a valid timestamp")?,
        caplen: f.len(),
        origlen: f.len(),
        data: f.into(),
        interface: None,
        link_type: 1,
        pre_parsed: None,
        origin: None,
    })
}

/// [`udp_packet`] carrying an INVITE that opens the dialog `call_id`.
///
/// # Errors
///
/// As [`udp_packet`].
pub fn invite_packet(call_id: &str) -> Result<crate::capture::Packet, String> {
    let call = format!("Call-ID: {call_id}");
    udp_packet(&build_sip_message(
        "INVITE sip:b@example.com SIP/2.0",
        &[
            "Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-1",
            "From: <sip:a@example.com>;tag=1",
            "To: <sip:b@example.com>",
            &call,
            "CSeq: 1 INVITE",
        ],
        b"",
    ))
}

thread_local! {
    /// The test clock of this thread: its zero, and how far it has been
    /// moved. `None` until [`test_clock_start`].
    static TEST_CLOCK: std::cell::Cell<Option<(Instant, Duration)>> =
        const { std::cell::Cell::new(None) };
}

/// Start this thread's test clock at the present instant. A loop that reads
/// time through a `fn() -> Instant` field is given [`test_clock_now`]; the
/// test then moves time with [`test_clock_advance`] instead of waiting.
pub fn test_clock_start() {
    TEST_CLOCK.with(|c| c.set(Some((Instant::now(), Duration::ZERO))));
}

/// The test clock's present instant: its zero plus every advance so far.
/// Reading it does not move it. Before [`test_clock_start`] on this thread,
/// the real clock.
pub fn test_clock_now() -> Instant {
    TEST_CLOCK
        .with(std::cell::Cell::get)
        .map_or_else(Instant::now, |(zero, moved)| zero + moved)
}

/// Move this thread's test clock forward by `by`.
pub fn test_clock_advance(by: Duration) {
    TEST_CLOCK.with(|c| {
        if let Some((zero, moved)) = c.get() {
            c.set(Some((zero, moved.saturating_add(by))));
        }
    });
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::capture_logs;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The one call site of the event below. Nothing else in the suite
    /// reaches it, so the thread that reaches it first decides its cached
    /// interest.
    fn announce(n: u32) {
        tracing::info!("capture_logs interest probe {n}");
    }

    /// An event is captured even when another thread, with no subscriber of
    /// its own, reached its call site first while the capture was running.
    ///
    /// `tracing` registers a call site the first time any thread reaches it
    /// and caches the combined interest of every live dispatcher. With exactly
    /// one dispatcher alive (this capture's), tracing-core takes a shortcut:
    /// it asks only the REGISTERING thread's default subscriber. A thread with
    /// none answers "never", and the call site then stays silent for every
    /// thread, the capturing one included, until something rebuilds the cache.
    /// Rebuilding once at the start of the capture does not cover a call site
    /// first reached after that. That is how
    /// `a_relay_that_is_down_is_reported_once_not_once_per_stream` lost its
    /// closing line in CI.
    ///
    /// Deterministic when this test runs alone (`cargo test --lib
    /// capture_logs_sees_a_call_site`), where no other dispatcher exists.
    /// Inside the full suite another test's capture may happen to be alive,
    /// which hides the defect, so run it alone to see it fail.
    #[test]
    fn capture_logs_sees_a_call_site_another_thread_registered_first() -> Result<(), TestError> {
        let mut joined = None;
        let logs = capture_logs(tracing::Level::INFO, || {
            joined = Some(std::thread::spawn(|| announce(1)).join());
            announce(2);
        });
        joined
            .ok_or("capture_logs ran the closure")?
            .map_err(|e| format!("the probe thread does not panic: {e:?}"))?;
        assert!(
            logs.contains("capture_logs interest probe 2"),
            "the capturing thread's event was dropped because a thread with \
             no subscriber registered its call site first: {logs:?}"
        );
        Ok(())
    }
}

/// A topology-hiding secret for a test, minted at run time rather than
/// pasted (a pasted one is what CodeQL's hard-coded-cryptographic-value rule
/// reports; `tests/hardcoded_crypto_material_test.rs` holds the tree to it).
///
/// The tests need the properties `digest_leak::tests::nonce_for` gives a
/// nonce: the same label is the same secret, and different labels differ.
/// Hex text, so it is never empty and never holds a NUL, which OpenSIPS could
/// not hold either.
///
/// One label is special, because a test that names the outcome of a WRONG
/// secret needs that outcome not to depend on the draw: `"wrong"` is the
/// `"right"` secret with bit 5 (0x20) of every byte flipped. It then decodes
/// every byte of a Call-ID with that bit flipped, and the `.` of
/// `example.com` becomes 0x0e, which no Call-ID holds, so the decode is
/// always refused as undecodable. Flipping 0x20 in a hex digit or letter
/// never gives a NUL.
#[cfg(feature = "tls")]
pub fn th_test_secret(label: &str) -> Vec<u8> {
    if label == "wrong" {
        return th_test_secret("right")
            .into_iter()
            .map(|b| b ^ 0x20)
            .collect();
    }
    use std::collections::HashMap;
    use std::sync::OnceLock;
    use std::time::{SystemTime, UNIX_EPOCH};
    static MINTED: OnceLock<parking_lot::Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    let mut minted = MINTED
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock();
    if let Some(s) = minted.get(label) {
        return s.clone();
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let distinct = minted.len() as u64;
    let minted_now = format!("{:016x}", nanos.rotate_left(13) ^ distinct).into_bytes();
    minted.insert(label.to_string(), minted_now.clone());
    minted_now
}

/// The two INVITEs of one call through OpenSIPS `topology_hiding("C")`: the
/// caller leg, then the hidden leg 4 ms later, whose Call-ID OpenSIPS encoded
/// with the secret [`th_test_secret`] mints for `opensips_label`. Both carry
/// From tag `ft0100`. Addresses are RFC 5737.
///
/// Returns `([caller_invite, hidden_invite], caller_call_id, hidden_call_id)`.
#[cfg(feature = "tls")]
pub fn th_hidden_call_messages(
    opensips_label: &str,
) -> Result<([crate::sip::SipMessage; 2], String, String), String> {
    let caller = "a84b4c76e66710@example.com".to_string();
    let hidden =
        crate::sip::th_callid::encode(&caller, None, &th_test_secret(opensips_label), "DLGCH_");
    let t0 = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH + chrono::TimeDelta::days(20_000);
    let invite = |i: i64, cid: &str, src: [u8; 4], dst: [u8; 4]| {
        let raw = build_sip_message(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=ft0100",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {cid}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        crate::sip::parser::parse_sip(
            &raw,
            t0 + chrono::TimeDelta::milliseconds(i * 4),
            std::net::IpAddr::from(src),
            std::net::IpAddr::from(dst),
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("parse: {e:?}"))
    };
    let msgs = [
        invite(0, &caller, [192, 0, 2, 10], [192, 0, 2, 1])?,
        invite(1, &hidden, [192, 0, 2, 1], [198, 51, 100, 20])?,
    ];
    Ok((msgs, caller, hidden))
}

/// A store holding both INVITEs of [`th_hidden_call_messages`] for
/// `opensips_label`, decoding with the secret minted for `store_label`, or not
/// decoding when it is `None`. Equal labels are the right secret.
///
/// Returns `(store, caller_call_id, hidden_call_id)`.
#[cfg(feature = "tls")]
pub fn th_hidden_call_store(
    opensips_label: &str,
    store_label: Option<&str>,
) -> Result<(crate::sip::dialog_store::DialogStore, String, String), String> {
    let (msgs, caller, hidden) = th_hidden_call_messages(opensips_label)?;
    let mut ds = th_store(store_label.map(th_test_secret).as_deref())?;
    for m in msgs {
        ds.process_message(m);
    }
    Ok((ds, caller, hidden))
}

/// An empty store that decodes with `key` and prefix `DLGCH_`, or does not
/// decode when `key` is `None`.
#[cfg(feature = "tls")]
pub fn th_store(key: Option<&[u8]>) -> Result<crate::sip::dialog_store::DialogStore, String> {
    use crate::sip::th_callid::{SecretSource, ThCallid, ThCallidKey};
    let th = match key {
        Some(k) => Some(Arc::new(ThCallid::new(
            ThCallidKey::from_bytes(k)?,
            "DLGCH_",
            SecretSource::File,
        )?)),
        None => None,
    };
    Ok(crate::sip::dialog_store::DialogStore::new(100, false).with_th_callid(th))
}

/// `n` INVITE dialogs, `media-<i>@example.com`, each from a different
/// RFC 5737 address, with one RTP stream from that address linked to it; and
/// one more stream linked to no call. The fixture for a pass over every
/// dialog that reads each dialog's streams.
///
/// # Errors
///
/// A message failing to parse, which would be a defect in the parser.
pub fn calls_with_media(
    n: u8,
) -> Result<
    (
        crate::sip::dialog_store::DialogStore,
        crate::rtp::stream_store::StreamStore,
    ),
    String,
> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let mut ds = crate::sip::dialog_store::DialogStore::new(1000, false);
    let mut ss = crate::rtp::stream_store::StreamStore::new(1000);
    let at = chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_718_452_800);
    let callee = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let rtp = |ssrc: u32| crate::rtp::parser::RtpHeader {
        version: 2,
        padding: false,
        extension: false,
        csrc_count: 0,
        marker: false,
        payload_type: 0,
        sequence: 1,
        timestamp: 160,
        ssrc,
        payload_offset: 12,
    };
    for i in 0..n {
        let caller = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i.saturating_add(1)));
        let call_id = format!("media-{i}@example.com");
        let raw = build_sip_message(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK{i}"),
                &format!("From: <sip:alice{i}@example.com>;tag=f{i}"),
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = crate::sip::parser::parse_sip(
            &raw,
            at + chrono::TimeDelta::seconds(i64::from(i)),
            caller,
            callee,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("fixture INVITE {i} must parse: {e:?}"))?;
        ds.process_message(msg);
        let packet = udp_parsed(
            SocketAddr::new(caller, 40000),
            SocketAddr::new(callee, 50000),
            &[0u8; 172],
        );
        ss.process_rtp(&packet, &rtp(0x5000 + u32::from(i)), at);
        ss.link_to_dialog(caller, 40000, &call_id);
    }
    let stray = udp_parsed(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 40000),
        SocketAddr::new(callee, 50002),
        &[0u8; 172],
    );
    ss.process_rtp(&stray, &rtp(0x6000), at);
    Ok((ds, ss))
}
