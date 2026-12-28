// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Starting and stopping a uprobe TLS capture on an agent's request: the
//! background capture behind `start_tls_capture`.
//!
//! # Why an agent may start this at all
//!
//! Every other capture on sipnab's MCP surface is a **file**: `open_capture`
//! swaps one pcap for another inside a directory an operator named. This one
//! installs kernel probes on a running process's TLS library, which is a
//! different kind of act, and it carries its own opt-in
//! (`--mcp-allow-tls-capture`) for exactly that reason.
//!
//! # The single-writer rule
//!
//! sipnab's stores have one writer (invariant "One writer per store, per run mode", `docs/internals/invariants.md`).
//! A uprobe capture is a **live** writer that never finishes on its own, so it
//! may only start when the existing source has stopped for good: a file source,
//! already exhausted. `start_tls_capture` enforces that before spawning, the
//! same precondition `open_capture` uses and for the same reason.
//!
//! # Privilege
//!
//! Installing a uprobe needs root at the moment of the install, and sipnab
//! routinely drops privileges after opening its capture devices. A server that
//! has dropped cannot install probes, and the tool says so with the reason
//! rather than returning an empty capture that looks like a quiet trunk.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::{Mutex, RwLock};

use crate::capture::UprobeTarget;
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog_store::DialogStore;

/// What a finished uprobe capture leaves behind for the poller.
#[derive(Debug, Clone)]
pub struct TlsCaptureOutcome {
    /// SIP messages the probes delivered and the acceptance rules kept.
    pub messages: u64,
    /// Records the kernel dropped because the reader fell behind.
    ///
    /// Reported rather than folded into the message count: these are messages
    /// that existed and are missing, which is a different fact from a quiet
    /// trunk and the only one an agent could not otherwise discover.
    pub lost: u64,
    /// Why the capture stopped, when it was not an ordinary stop.
    pub error: Option<String>,
}

/// A running uprobe capture, shared between its worker and the tool handlers.
#[derive(Debug)]
pub struct TlsCapture {
    /// Capture instance this fills, matching what `capture_status` reports.
    pub instance: String,
    /// The libraries being probed, as `path:symbol`, for progress reports.
    pub targets: Vec<String>,
    /// SIP messages delivered so far.
    pub messages: AtomicU64,
    /// Set by `stop_tls_capture` and by shutdown; the worker checks it.
    pub stop: AtomicBool,
    /// Set once the worker has finished and `outcome` holds its result.
    pub done: AtomicBool,
    /// The finished capture's counts, present once `done`.
    pub outcome: Mutex<Option<TlsCaptureOutcome>>,
    /// When the capture started, for the elapsed figure.
    pub started: std::time::Instant,
}

impl TlsCapture {
    /// A capture of `targets` filling `instance`, before the worker runs.
    fn new(targets: Vec<String>, instance: &str) -> Self {
        Self {
            instance: instance.to_string(),
            targets,
            messages: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            done: AtomicBool::new(false),
            outcome: Mutex::new(None),
            started: std::time::Instant::now(),
        }
    }

    /// A handle with no worker behind it, for tests that exercise the
    /// stop protocol without installing anything in a kernel.
    #[doc(hidden)]
    #[must_use]
    pub fn new_for_test(targets: Vec<String>, instance: &str) -> Self {
        Self::new(targets, instance)
    }

    /// Whether the worker has finished.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    /// Ask the worker to stop. Returns once the request is recorded, not once
    /// the probes are gone — poll [`Self::finished`] for that.
    ///
    /// The probes outlive the process if it dies without removing them, which
    /// is why the worker owns them and removes them on the way out rather than
    /// this function trying to.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Start a uprobe capture on `targets`, filling the shared stores.
///
/// # Errors
///
/// Fails only when the thread cannot be spawned. An attach that fails — no
/// permission, no tracefs, a symbol that will not resolve — is reported through
/// [`TlsCaptureOutcome::error`], because a caller that already saw the capture
/// start needs the outcome channel to learn it did not.
///
/// # Side effects
///
/// Spawns a detached OS thread named `mcp-tls-capture` which installs kernel
/// uprobes, writes both stores, and removes the probes before it exits.
pub fn spawn(
    targets: Vec<UprobeTarget>,
    instance: &str,
    dialog_store: Arc<RwLock<DialogStore>>,
    stream_store: Arc<RwLock<StreamStore>>,
) -> std::io::Result<Arc<TlsCapture>> {
    let described = targets
        .iter()
        .map(|t| format!("{}:{}", t.library, t.symbol))
        .collect();
    let capture = Arc::new(TlsCapture::new(described, instance));
    let worker = Arc::clone(&capture);

    std::thread::Builder::new()
        .name("mcp-tls-capture".to_string())
        .spawn(move || {
            let (messages, lost, error) = run(&targets, &worker, &dialog_store, &stream_store);
            *worker.outcome.lock() = Some(TlsCaptureOutcome {
                messages,
                lost,
                error,
            });
            // Release, paired with the Acquire in `finished`: the outcome must
            // be visible to whoever sees `done`.
            worker.done.store(true, Ordering::Release);
            tracing::info!(
                "MCP start_tls_capture finished: {messages} SIP message(s), \
                 {lost} record(s) lost. Probes removed."
            );
        })?;
    Ok(capture)
}

/// Attach, drain until asked to stop, and process everything into the stores.
///
/// Returns `(messages, lost, error)`.
#[cfg(all(target_os = "linux", feature = "native"))]
fn run(
    targets: &[UprobeTarget],
    capture: &TlsCapture,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
) -> (u64, u64, Option<String>) {
    use crate::capture::uprobe::reader::{Target, UprobeReader};

    let attach: Vec<Target> = targets
        .iter()
        .map(|t| Target {
            library: std::path::PathBuf::from(&t.library),
            symbol: t.symbol.clone(),
            discovered: t.discovered,
        })
        .collect();

    let mut reader = match UprobeReader::attach_many(
        std::path::Path::new(crate::capture::uprobe::TRACEFS),
        &attach,
    ) {
        Ok(r) => r,
        Err(e) => return (0, 0, Some(format!("attach failed: {e}"))),
    };

    // Unbounded in effect: the reader hands packets over synchronously inside
    // `drain_once`, and this thread drains them immediately afterwards. A small
    // bounded channel would deadlock the very thread that must empty it.
    let (tx, rx) = crate::capture::channel::packet_channel(4096);
    let mut rtp_heuristic = crate::rtp::heuristic::RtpHeuristic::new();
    let opts = crate::pipeline::PipelineOptions::default();
    let mut messages = 0u64;

    while !capture.stop.load(Ordering::Relaxed) && !crate::signals::shutdown_requested() {
        let sent = reader.drain_once(&tx);
        for packet in rx.try_iter() {
            if ingest(
                &packet,
                dialog_store,
                stream_store,
                &mut rtp_heuristic,
                &opts,
            ) {
                messages += 1;
                capture.messages.store(messages, Ordering::Relaxed);
            }
        }
        if sent == 0 {
            // A probe fires only when the application writes, which on a quiet
            // trunk is rarely. Sleeping beats spinning every ring.
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    let lost = reader.lost();
    reader.report_missing();
    // `reader` drops here: rings first, then probes, which is the only order
    // the kernel accepts.
    drop(reader);
    (messages, lost, None)
}

/// Feed one packet the probes delivered into the stores, and say whether it
/// counts as a delivered message.
///
/// The body of `run`'s drain loop, as a function of its inputs, so the one
/// part of a uprobe capture that needs no kernel can be driven without one:
/// the loop around it starts only after `attach_many` has installed probes,
/// which takes root.
///
/// A read that cannot be labeled with a transport is recorded as undecodable,
/// and an empty read is skipped; neither counts.
#[cfg(all(target_os = "linux", feature = "native"))]
fn ingest(
    packet: &crate::capture::packet::Packet,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    rtp_heuristic: &mut crate::rtp::heuristic::RtpHeuristic,
    opts: &crate::pipeline::PipelineOptions,
) -> bool {
    let Ok(parsed) = crate::capture::decode_captured_frame(packet) else {
        return false;
    };
    if parsed.payload.is_empty() {
        return false;
    }
    // These bytes arrived as plaintext already; nothing to decrypt.
    let mut decrypt = crate::pipeline::MediaDecrypt::default();
    crate::pipeline::process_packet(
        &parsed,
        dialog_store,
        stream_store,
        rtp_heuristic,
        opts,
        &mut decrypt,
        // RE4 joins a relay's ports to a call. These bytes were
        // lifted from a process with no addressing at all, so there
        // is no socket to ask about.
        None,
    );
    true
}

/// Everywhere else this is unreachable — `start_tls_capture` refuses before
/// spawning — but it must still compile, and it must not report a silent
/// success if it ever runs.
#[cfg(not(all(target_os = "linux", feature = "native")))]
fn run(
    _targets: &[UprobeTarget],
    _capture: &TlsCapture,
    _dialog_store: &Arc<RwLock<DialogStore>>,
    _stream_store: &Arc<RwLock<StreamStore>>,
) -> (u64, u64, Option<String>) {
    (
        0,
        0,
        Some(
            "uprobe capture needs Linux kernel uprobes and a sipnab built with \
             the `native` feature"
                .to_string(),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The handle must describe what it is probing before any packet arrives —
    /// an agent polls this to learn whether the capture it asked for is the one
    /// that started.
    #[test]
    fn the_handle_names_its_targets_up_front() -> Result<(), TestError> {
        let c = TlsCapture::new(vec!["/usr/lib/libssl.so.3:SSL_write".to_string()], "cap-1");
        assert_eq!(c.instance, "cap-1");
        assert_eq!(c.targets, vec!["/usr/lib/libssl.so.3:SSL_write"]);
        assert_eq!(c.messages.load(Ordering::Relaxed), 0);
        assert!(!c.finished(), "nothing has run yet");
        Ok(())
    }

    /// A capture that cannot attach still finishes, and says why.
    ///
    /// `spawn` returns as soon as the thread starts, so an attach failure --
    /// no permission, no tracefs, an unresolvable symbol -- cannot come back
    /// as its `Err`. It has to arrive through the outcome, because an agent
    /// that already saw the capture start will otherwise wait forever on a
    /// probe that was never installed.
    ///
    /// Driven with a library path that cannot exist, so the attach fails for a
    /// reason that needs no privileges to produce and no kernel state to
    /// clean up afterwards.
    #[test]
    fn a_capture_that_cannot_attach_finishes_and_reports_the_reason() -> Result<(), TestError> {
        let dialogs = Arc::new(RwLock::new(DialogStore::new(16, false)));
        let streams = Arc::new(RwLock::new(StreamStore::new(16)));
        let target = UprobeTarget {
            library: "/nonexistent/libssl.so.0".to_string(),
            symbol: "SSL_write".to_string(),
            discovered: Some(1),
        };

        let cap = spawn(vec![target], "cap-fail", dialogs, streams)
            .map_err(|e| format!("the thread spawns: {e:?}"))?;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !cap.finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "a capture that cannot attach must still finish; an agent \
                 polling `finished` would otherwise wait forever"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let outcome = cap.outcome.lock().clone().ok_or("an outcome is recorded")?;
        assert!(
            outcome.error.is_some(),
            "the failure must reach the caller through the outcome, since \
             spawn already returned Ok: {outcome:?}"
        );
        assert_eq!(outcome.messages, 0, "nothing was captured");
        Ok(())
    }

    /// The handle describes every target it was given, not just the first.
    ///
    /// An agent asked for N libraries and needs to see that N started. A list
    /// that silently held one would report a narrower capture than the one
    /// running.
    #[test]
    fn the_handle_describes_every_target_it_was_given() -> Result<(), TestError> {
        let c = TlsCapture::new(
            vec![
                "/usr/lib/libssl.so.3:SSL_write".to_string(),
                "/usr/lib/libgnutls.so.30:gnutls_record_send".to_string(),
            ],
            "cap-many",
        );
        assert_eq!(
            c.targets.len(),
            2,
            "both targets are described: {:?}",
            c.targets
        );
        assert!(
            c.targets.iter().all(|t| t.contains(':')),
            "each is library:symbol, which is what an agent matches on: {:?}",
            c.targets
        );
        Ok(())
    }

    /// Stopping is a request, not an act: the worker owns the probes and must
    /// remove them itself, in the one order the kernel accepts.
    #[test]
    fn requesting_a_stop_is_recorded_without_claiming_the_capture_ended() -> Result<(), TestError> {
        let c = TlsCapture::new(vec!["x:y".to_string()], "cap-2");
        c.request_stop();
        assert!(c.stop.load(Ordering::Relaxed));
        assert!(
            !c.finished(),
            "the probes are still installed until the worker removes them, and \
             reporting otherwise would have an agent believe the kernel is clean"
        );
        Ok(())
    }

    /// A handle built for a test is the same unstarted handle `spawn` makes:
    /// nothing counted, no outcome, not finished.
    #[test]
    fn a_handle_built_for_a_test_starts_unfinished_with_no_outcome() -> Result<(), TestError> {
        let c = TlsCapture::new_for_test(vec!["x:y".to_string()], "cap-t");
        assert_eq!(c.instance, "cap-t");
        assert!(!c.finished());
        assert!(!c.stop.load(Ordering::Relaxed));
        assert!(
            c.outcome.lock().is_none(),
            "an outcome before the worker ran would be a result nobody produced"
        );
        Ok(())
    }

    /// Bytes an application handed its TLS library, as the uprobe reader
    /// packages them: no addressing, and the process named as the source.
    #[cfg(all(target_os = "linux", feature = "native"))]
    fn lifted(bytes: &[u8], ip_protocol: u8) -> crate::capture::packet::Packet {
        let unspecified = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        crate::capture::packet::Packet::with_pre_parsed(
            chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_781_524_800), // 2026-06-15T12:00:00Z
            bytes.to_vec(),
            Some("uprobe:opensips/1234".to_string()),
            crate::capture::packet::PreParsed {
                src_addr: unspecified,
                dst_addr: unspecified,
                src_port: 0,
                dst_port: 0,
                ip_protocol,
                hep: None,
                vcon: None,
            },
        )
    }

    /// What the drain loop does with each packet the probes hand it: a SIP
    /// message reaches the dialog store and counts; an empty read and a read
    /// that cannot be labeled with a transport do neither.
    ///
    /// Driven through the extracted per-packet step because the loop around it
    /// cannot run here: it starts only after `attach_many` has installed
    /// kernel uprobes, which needs root and tracefs, and a test that needed
    /// either would either be skipped everywhere it matters or leave kernel
    /// state behind when it failed.
    #[cfg(all(target_os = "linux", feature = "native"))]
    #[test]
    fn each_drained_read_counts_only_if_it_reached_the_stores() -> Result<(), TestError> {
        let dialogs = Arc::new(RwLock::new(DialogStore::new(16, false)));
        let streams = Arc::new(RwLock::new(StreamStore::new(16)));
        let mut heuristic = crate::rtp::heuristic::RtpHeuristic::new();
        let opts = crate::pipeline::PipelineOptions::default();
        let invite = crate::test_utils::build_sip_message(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKlifted",
                "From: <sip:alice@example.com>;tag=a1",
                "To: <sip:bob@example.com>",
                "Call-ID: lifted@example.invalid",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );

        assert!(
            ingest(
                &lifted(&invite, 6),
                &dialogs,
                &streams,
                &mut heuristic,
                &opts
            ),
            "a SIP message the probes delivered is counted"
        );
        assert!(
            dialogs.read().get("lifted@example.invalid").is_some(),
            "and counting it means it reached the dialog store"
        );

        assert!(
            !ingest(&lifted(b"", 6), &dialogs, &streams, &mut heuristic, &opts),
            "an empty read is not a message"
        );
        assert!(
            !ingest(
                &lifted(&invite, 50),
                &dialogs,
                &streams,
                &mut heuristic,
                &opts
            ),
            "a read no transport can be named for is recorded as undecodable, \
             not counted as a message"
        );
        assert_eq!(
            dialogs.read().len(),
            1,
            "neither of the refused reads created a dialog"
        );
        Ok(())
    }
}
