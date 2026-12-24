// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! End-to-end HEP tests (verification plan M3 — T3.6).
//!
//! Drives the real `sipnab` HEP surfaces over UDP:
//!   * `--hep-listen` ingests synthetic HEP3 datagrams → SIP message surfaces
//!   * `--hep-allow` CIDR allowlist accepts loopback / rejects an excluded range
//!   * `--hep-rate-limit` drops a burst above the threshold
//!   * `--hep-send` forwards captured SIP as HEP3 to a collector socket
//!
//! HEP3 datagrams are built with the production encoder
//! (`sipnab::capture::hep::build_hep_v3`) so the test exercises the real wire
//! format the listener parses.
#![cfg(all(unix, feature = "hep"))]

#[path = "support/secret_file.rs"]
mod secret_file;

use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/ports.rs"]
mod ports;
#[path = "support/socket_close.rs"]
mod socket_close;
#[path = "support/mod.rs"]
mod support;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use sipnab::capture::hep::{HepEndpoint, HepProtocol, build_hep_v3, parse_hep};

include!("support/timeout.rs");
include!("support/teardown.rs");
include!("support/drain.rs");

use support::TestError;

/// Call-ID embedded in the synthetic INVITE; tests grep stdout for it.
const CALL_ID: &str = "hep-test-call-1@127.0.0.1";

/// A minimal but parseable SIP INVITE used as the HEP payload.
fn invite_bytes() -> Vec<u8> {
    let msg = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKhep\r\n\
         From: <sip:alice@example.com>;tag=1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    msg.into_bytes()
}

/// A HEP3 datagram wrapping `payload` as a loopback SIP/UDP message, built
/// with the production `build_hep_v3` encoder.
///
/// # Arguments
/// * `payload` — the SIP message bytes to encapsulate.
///
/// # Returns
/// The encoded HEP3 datagram.
fn hep3_sip(payload: &[u8]) -> Result<Vec<u8>, TestError> {
    let ep = HepEndpoint {
        src_addr: "127.0.0.1".parse()?,
        dst_addr: "127.0.0.1".parse()?,
        src_port: 5060,
        dst_port: 5062,
        transport: sipnab::net::TransportProto::Udp,
    };
    Ok(build_hep_v3(
        &ep,
        Utc::now(),
        HepProtocol::Sip,
        0,
        None,
        payload,
    ))
}

/// A HEP3 datagram like [`hep3_sip`], stamped with `capture_id` and carrying
/// `key` as its plain-mode auth chunk.
///
/// # Arguments
/// * `capture_id` — the capture-agent id (HEP chunk 0x000c) the sender claims.
/// * `key` — the shared secret presented in the 0x000e chunk.
/// * `payload` — the SIP message bytes to encapsulate.
fn hep3_sip_keyed(capture_id: u32, key: &str, payload: &[u8]) -> Result<Vec<u8>, TestError> {
    let ep = HepEndpoint {
        src_addr: "127.0.0.1".parse()?,
        dst_addr: "127.0.0.1".parse()?,
        src_port: 5060,
        dst_port: 5062,
        transport: sipnab::net::TransportProto::Udp,
    };
    Ok(build_hep_v3(
        &ep,
        Utc::now(),
        HepProtocol::Sip,
        capture_id,
        Some(key),
        payload,
    ))
}

/// A spawned `sipnab --hep-listen` process with line-buffered stdout/stderr.
struct HepListener {
    child: Child,
    port: u16,
    stdout_rx: mpsc::Receiver<String>,
    stderr_rx: mpsc::Receiver<String>,
}

impl HepListener {
    /// Spawn `sipnab -N --hep-listen 127.0.0.1:0 --json` plus `extra_args`,
    /// scraping the actual bound UDP port from the startup log.
    ///
    /// # Side effects
    /// Spawns the sipnab binary (stopped on drop with `terminate`), which binds
    /// an ephemeral loopback UDP port; panics if no port is reported within 10s.
    fn spawn(extra_args: &[&str]) -> Result<HepListener, TestError> {
        Self::spawn_with_log("info", extra_args)
    }

    /// As [`spawn`], with an explicit `SIPNAB_LOG` level (the per-packet
    /// rate-limit drop is logged at `debug`, so that test needs `debug`).
    fn spawn_with_log(log: &str, extra_args: &[&str]) -> Result<HepListener, TestError> {
        Self::spawn_inner(log, true, extra_args)
    }

    /// As [`spawn`], without `--quiet`, so the end-of-run summary and the
    /// NOT DECODED notice reach stderr.
    fn spawn_reporting(extra_args: &[&str]) -> Result<HepListener, TestError> {
        Self::spawn_inner("info", false, extra_args)
    }

    /// The one spawn: `quiet` decides whether `--quiet` is passed.
    fn spawn_inner(log: &str, quiet: bool, extra_args: &[&str]) -> Result<HepListener, TestError> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
        cmd.args(["-N", "--hep-listen", "127.0.0.1:0", "--json"]);
        if quiet {
            cmd.arg("--quiet");
        }
        cmd.args(extra_args);
        cmd.env("SIPNAB_LOG", log);
        cmd.env("NO_COLOR", "1");
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd.tied_to_test().spawn()?;
        let stdout_rx = line_reader(child.stdout.take().ok_or("stdout")?);
        let (stderr_tx, stderr_rx) = mpsc::channel();
        let stderr = child.stderr.take().ok_or("stderr")?;
        let mut port = None;
        // Scrape the bound port from stderr; forward the rest to stderr_rx.
        let (port_tx, port_rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                // `127.0.0.1:PORT`, followed on a stream listener by its
                // transport, as in `127.0.0.1:PORT (tcp)`.
                if let Some(rest) = line.split("HEP listener started on ").nth(1)
                    && let Some(addr) = rest.split_whitespace().next()
                    && let Some(p) = addr.rsplit(':').next()
                    && let Ok(p) = p.parse::<u16>()
                {
                    let _ = port_tx.send(p);
                }
                let _ = stderr_tx.send(line);
            }
        });

        let deadline = Instant::now() + test_timeout(10);
        while Instant::now() < deadline {
            if let Ok(p) = port_rx.recv_timeout(Duration::from_millis(200)) {
                port = Some(p);
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("sipnab --hep-listen exited early: {status}").into());
            }
        }
        let port = port.ok_or_else(|| {
            let _ = child.kill();
            "HEP listener did not report a bound port within 10s"
        })?;

        Ok(HepListener {
            child,
            port,
            stdout_rx,
            stderr_rx,
        })
    }

    /// Send a datagram to the listener from a fresh loopback UDP socket.
    ///
    /// # Side effects
    /// Binds an ephemeral UDP socket for the send.
    fn send(&self, datagram: &[u8]) -> Result<(), TestError> {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.send_to(datagram, ("127.0.0.1", self.port))?;
        Ok(())
    }

    /// Stop the listener the way `Drop` does and return how it exited.
    fn stop(mut self) -> Result<std::process::ExitStatus, TestError> {
        Ok(terminate(&mut self.child)?)
    }

    /// Wait up to `wait` for a stdout JSON line containing `needle`.
    ///
    /// # Returns
    /// The matching line, or `None` on timeout.
    fn wait_for_stdout(&self, needle: &str, wait: Duration) -> Option<String> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Ok(line) = self.stdout_rx.recv_timeout(Duration::from_millis(100))
                && line.contains(needle)
            {
                return Some(line);
            }
        }
        None
    }

    #[cfg(feature = "api")]
    /// Wait up to `wait` for a stderr line containing `needle`.
    ///
    /// # Returns
    /// The text after `needle` on that line, trimmed, or `None` on timeout.
    fn stderr_after(&self, needle: &str, wait: Duration) -> Option<String> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Ok(line) = self.stderr_rx.recv_timeout(Duration::from_millis(100))
                && let Some(rest) = line.split(needle).nth(1)
            {
                return Some(rest.trim().to_string());
            }
        }
        None
    }

    /// Wait up to `wait` for a stderr line containing `needle`.
    ///
    /// # Returns
    /// True if a matching line arrived before the deadline.
    fn wait_for_stderr(&self, needle: &str, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Ok(line) = self.stderr_rx.recv_timeout(Duration::from_millis(100))
                && line.contains(needle)
            {
                return true;
            }
        }
        false
    }
}

impl Drop for HepListener {
    fn drop(&mut self) {
        let _ = terminate(&mut self.child);
    }
}

/// Drain a child stream into a channel of lines on a background thread.
///
/// # Arguments
/// * `r` — readable stream (child stdout/stderr) to drain.
///
/// # Returns
/// Receiver yielding each line as it arrives.
///
/// # Side effects
/// Spawns a detached reader thread that runs until the stream closes.
fn line_reader<R: std::io::Read + Send + 'static>(r: R) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(r).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// A synthetic HEP3-wrapped INVITE sent to `--hep-listen` surfaces on `--json`
/// stdout with the right method and Call-ID.
#[test]
fn hep_listener_ingests_synthetic_hep3() -> Result<(), TestError> {
    let srv = HepListener::spawn(&["--hep-allow", "127.0.0.1/32"])?;
    srv.send(&hep3_sip(&invite_bytes())?)?;

    let line = srv
        .wait_for_stdout(CALL_ID, test_timeout(5))
        .ok_or("HEP-ingested INVITE must surface on --json stdout")?;
    let msg: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(msg["method"], "INVITE");
    assert_eq!(msg["call_id"], CALL_ID);
    Ok(())
}

/// The harness stops a listener that has done its work with SIGTERM, and the
/// listener exits 0 on its own -- it is not SIGKILLed.
///
/// A SIGKILLed child never writes its coverage profile, so every line the
/// listener ran under this harness went unrecorded. The exit status is the
/// observable half of that: `signal: 9` here is the profile being thrown away.
#[test]
fn the_listener_harness_stops_sipnab_with_a_clean_exit() -> Result<(), TestError> {
    let srv = HepListener::spawn(&["--hep-allow", "127.0.0.1/32"])?;
    srv.send(&hep3_sip(&invite_bytes())?)?;
    assert!(
        srv.wait_for_stdout(CALL_ID, test_timeout(5)).is_some(),
        "control: the listener must ingest a datagram before it is stopped"
    );

    let status = srv.stop()?;
    assert_eq!(
        status.code(),
        Some(0),
        "the listener must exit on SIGTERM, not be killed: {status}"
    );
    Ok(())
}

/// SIGHUP stops a run the way SIGTERM does, with its summary, and exits 129.
///
/// sipnab had no SIGHUP handler, so the default action ended the process at
/// once: no summary, no flush of `-O`, and an exit by signal 1. systemd counts
/// an exit by SIGHUP as clean, so `Restart=on-failure` left the packaged
/// service down with `Result=success` (OPS-5). A stop that exits 129
/// (128 + SIGHUP, the shell's convention) is a failure to systemd, which
/// restarts the service, and it still runs the shutdown path SIGTERM runs.
#[test]
fn sighup_stops_the_run_cleanly_and_exits_129() -> Result<(), TestError> {
    let mut srv = HepListener::spawn_reporting(&["--hep-allow", "127.0.0.1/32"])?;
    srv.send(&hep3_sip(&invite_bytes())?)?;
    assert!(
        srv.wait_for_stdout(CALL_ID, test_timeout(5)).is_some(),
        "control: the listener ingests a datagram before it is hung up"
    );
    let pid = libc::pid_t::try_from(srv.child.id())?;
    // SAFETY: kill(2) on the child this test spawned and has not reaped, so
    // the pid cannot have been reused.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0, "send SIGHUP");
    let deadline = Instant::now() + test_timeout(10);
    let status = loop {
        if let Some(status) = srv.child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err("sipnab did not exit within 10 s of SIGHUP".into());
        }
        thread::sleep(Duration::from_millis(20));
    };
    {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(
            status.signal(),
            None,
            "SIGHUP must be handled, not end the process by its default action: {status}"
        );
    }
    assert_eq!(
        status.code(),
        Some(129),
        "a SIGHUP stop exits 128 + 1, so systemd's Restart=on-failure restarts it: {status}"
    );
    // The run has exited, but its reader thread may still hold the summary:
    // read until the thread hangs up, not what has arrived so far.
    let stderr = drain_closed(&srv.stderr_rx, test_timeout(10));
    assert!(
        stderr.iter().any(|l| l.contains("packets captured")),
        "the stop must run the end-of-run summary, as SIGTERM does:\n{}",
        stderr.join("\n")
    );
    Ok(())
}

/// A TCP listener stopped by `--duration` reports every message its peer had
/// delivered before the deadline (CAP-2).
///
/// The run is frozen with SIGSTOP right after the frames are written and
/// resumed after its deadline, so the stop finds every frame still in the
/// socket. The reader used to return at the stop without reading them, and
/// the receive loop ended at its own deadline without reading what the
/// listener had queued: a run lost what its sender had sent.
#[test]
fn a_duration_stop_reports_every_message_delivered_before_it() -> Result<(), TestError> {
    const SENT: usize = 300;
    let srv = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-listen-transport",
        "tcp",
        "--duration",
        "3",
    ])?;
    let mut peer = std::net::TcpStream::connect(("127.0.0.1", srv.port))?;
    // An open stream, already being served: one message has come out the
    // other end before the rest are written.
    std::io::Write::write_all(&mut peer, &hep3_sip(&invite_bytes())?)?;
    assert!(
        srv.wait_for_stdout(CALL_ID, test_timeout(5)).is_some(),
        "control: the listener serves the connection before the burst"
    );
    write_cap2_burst(&mut peer, SENT)?;
    signal(&srv, libc::SIGSTOP)?;
    thread::sleep(Duration::from_secs(4));
    signal(&srv, libc::SIGCONT)?;

    let reported = cap2_reported_until_exit(&srv);
    drop(peer);
    assert_eq!(
        reported.len(),
        SENT,
        "every message delivered before the deadline is reported"
    );
    Ok(())
}

/// Write `count` HEP frames, OPTIONS numbered from 0, to `peer`; each one's
/// Call-ID is `cap2-<n>@127.0.0.1`.
fn write_cap2_burst(peer: &mut std::net::TcpStream, count: usize) -> Result<(), TestError> {
    for n in 0..count {
        let msg = format!(
            "OPTIONS sip:bob@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKcap2{n}\r\n\
             From: <sip:alice@example.com>;tag={n}\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: cap2-{n}@127.0.0.1\r\n\
             CSeq: 1 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n"
        );
        std::io::Write::write_all(peer, &hep3_sip(msg.as_bytes())?)?;
    }
    Ok(())
}

/// Send `sig` to the run under test.
fn signal(srv: &HepListener, sig: libc::c_int) -> Result<(), TestError> {
    let pid = libc::pid_t::try_from(srv.child.id())?;
    // SAFETY: kill(2) on the child this test spawned and has not reaped (the
    // listener reaps it only when dropped), so the pid cannot have been
    // reused; touches no memory.
    let sent = unsafe { libc::kill(pid, sig) };
    assert_eq!(sent, 0, "send signal {sig} to the run");
    Ok(())
}

/// The numbers of the `cap2-` messages the run reports on stdout, read until
/// its stdout closes or 15 s pass.
fn cap2_reported_until_exit(srv: &HepListener) -> std::collections::BTreeSet<String> {
    let mut reported = std::collections::BTreeSet::new();
    let deadline = Instant::now() + test_timeout(15);
    while Instant::now() < deadline {
        match srv.stdout_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                if let Some(rest) = line.split("cap2-").nth(1)
                    && let Some(n) = rest.split('@').next()
                {
                    reported.insert(n.to_string());
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    reported
}

/// A TCP listener stopped by `--duration` reports what a peer sent before
/// the deadline on a connection the kernel had completed and sipnab had not
/// yet accepted (CAP-2).
///
/// The run is frozen with SIGSTOP before the peer connects, so the kernel
/// completes the connection and queues the frames while sipnab can accept
/// nothing; it is resumed after its deadline. The accept loop used to stop
/// at the deadline and close such a connection unread.
///
/// The freeze can land in the instant between the accept loop's stop check
/// and its accept, which would accept the connection before the stop. That
/// passes this test without the fix; it cannot fail it.
#[test]
fn a_duration_stop_reports_a_connection_it_had_not_yet_accepted() -> Result<(), TestError> {
    const SENT: usize = 300;
    let srv = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-listen-transport",
        "tcp",
        "--duration",
        "3",
    ])?;
    signal(&srv, libc::SIGSTOP)?;
    let mut peer = std::net::TcpStream::connect(("127.0.0.1", srv.port))?;
    write_cap2_burst(&mut peer, SENT)?;
    thread::sleep(Duration::from_secs(4));
    signal(&srv, libc::SIGCONT)?;

    let reported = cap2_reported_until_exit(&srv);
    drop(peer);
    assert_eq!(
        reported.len(),
        SENT,
        "every message on the connection waiting at the deadline is reported"
    );
    Ok(())
}

/// A signal stops a TCP listener with a connection still waiting in its
/// backlog, and the run exits cleanly: the waiting connection does not hold
/// the exit.
///
/// A signal ends the receive loop at once, without reading what the
/// listener still delivers, so the listener takes nothing from its backlog
/// at a signal. The SIGTERM is sent while the run is frozen, so it is seen
/// before the connection can be accepted.
#[test]
fn a_signal_stop_with_a_connection_waiting_exits_cleanly() -> Result<(), TestError> {
    const SENT: usize = 300;
    let mut srv = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-listen-transport",
        "tcp",
    ])?;
    signal(&srv, libc::SIGSTOP)?;
    let mut peer = std::net::TcpStream::connect(("127.0.0.1", srv.port))?;
    write_cap2_burst(&mut peer, SENT)?;
    signal(&srv, libc::SIGTERM)?;
    signal(&srv, libc::SIGCONT)?;

    let reported = cap2_reported_until_exit(&srv);
    let status = terminate(&mut srv.child)?;
    drop(peer);
    assert!(
        reported.len() <= SENT,
        "nothing is reported twice: {}",
        reported.len()
    );
    assert_eq!(
        status.code(),
        Some(0),
        "a signal stop with a connection waiting exits cleanly: {status}"
    );
    Ok(())
}

/// With `--hep-allow 10.0.0.0/8`, a loopback-sourced datagram is rejected by
/// the allowlist before it can surface on stdout — proven by the positive
/// per-packet drop log, not by waiting out a window of stdout silence.
#[test]
fn hep_allowlist_rejects_source_outside_cidr() -> Result<(), TestError> {
    // Loopback packets come from 127.0.0.1, which is NOT in 10.0.0.0/8, so the
    // allowlist must drop them. Run at debug so the per-packet allowlist drop is
    // logged, and synchronize on that event instead of proving a negative by
    // waiting for a fixed period of stdout silence.
    let srv = HepListener::spawn_with_log("debug", &["--hep-allow", "10.0.0.0/8"])?;
    srv.send(&hep3_sip(&invite_bytes())?)?;

    // Positive proof of the drop: the listener logs the allowlist rejection for
    // this exact packet. That check runs before any pipeline output, so once we
    // observe it the INVITE has been discarded and can never reach stdout.
    assert!(
        srv.wait_for_stderr(
            "Dropping HEP packet from non-allowed source",
            test_timeout(5),
        ),
        "a packet from a non-allowlisted source must be dropped by the allowlist"
    );

    // Having synchronized on the drop, confirm the Call-ID never surfaced. This
    // is now a bounded check taken *after* the packet is fully handled, not a
    // race against a timing window.
    assert!(
        srv.wait_for_stdout(CALL_ID, Duration::from_millis(200))
            .is_none(),
        "a dropped packet must never surface on --json stdout"
    );
    Ok(())
}

/// A HEP3 datagram whose HMAC token is stamped `skew` seconds in the past.
///
/// Built with the production token encoder, so the only thing wrong with it is
/// the clock — which is the condition the acceptance window is about.
fn hep3_sip_hmac_skewed(
    key: &str,
    payload: &[u8],
    skew: u64,
    nonce_byte: u8,
) -> Result<Vec<u8>, TestError> {
    use sipnab::capture::hep::{HepHmacSigning, build_hep_v3_hmac};
    let ep = HepEndpoint {
        src_addr: "127.0.0.1".parse()?,
        dst_addr: "127.0.0.1".parse()?,
        src_port: 5060,
        dst_port: 5062,
        transport: sipnab::net::TransportProto::Udp,
    };
    let ts = (Utc::now().timestamp().max(0) as u64).saturating_sub(skew);
    let nonce = [nonce_byte; 16];
    Ok(build_hep_v3_hmac(
        &ep,
        Utc::now(),
        HepProtocol::Sip,
        0,
        &HepHmacSigning {
            key: key.as_bytes(),
            token_ts: ts,
            nonce: &nonce,
        },
        payload,
    ))
}

/// `--hep-hmac-window` decides whether a clock-skewed agent is heard at all.
///
/// The failure this settles is the hardest one on a collector to attribute: a
/// sender whose clock is out by more than the window has EVERY packet dropped,
/// and the symptom is a collector that receives nothing — which an operator
/// reads as routing, or a firewall, or the agent being down. The observation
/// here is the packet itself surfacing on stdout, not a log line, because
/// "was this agent heard" is the question the window answers.
///
/// Ninety seconds of skew: outside the shipped thirty, inside a widened one.
#[test]
fn hep_hmac_window_decides_whether_a_skewed_sender_is_heard() -> Result<(), TestError> {
    const KEY: &str = "hmac-window-probe-key";
    let payload = invite_bytes();

    let shipped = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-auth",
        KEY,
        "--hep-auth-mode",
        "hmac",
    ])?;
    shipped.send(&hep3_sip_hmac_skewed(KEY, &payload, 90, 0xA1)?)?;
    assert!(
        shipped
            .wait_for_stdout(CALL_ID, Duration::from_millis(750))
            .is_none(),
        "ninety seconds of skew is outside the shipped thirty-second window, so \
         the packet must be dropped — otherwise this test cannot tell the \
         window apart from no window at all"
    );
    drop(shipped);

    let widened = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-auth",
        KEY,
        "--hep-auth-mode",
        "hmac",
        "--hep-hmac-window",
        "120",
    ])?;
    widened.send(&hep3_sip_hmac_skewed(KEY, &payload, 90, 0xB2)?)?;
    let line = widened
        .wait_for_stdout(CALL_ID, test_timeout(5))
        .ok_or("--hep-hmac-window 120 must let the same ninety-second skew through")?;
    let msg: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(msg["call_id"], CALL_ID);
    Ok(())
}

/// The refusal warning quotes the window this run is enforcing.
///
/// The message names the number so an operator can tell "the sender is 40 s out
/// of a 30 s window" from "the sender is 4000 s out"; a warning that quoted a
/// constant while the run enforced something else would send them to check the
/// wrong clock.
#[test]
fn the_skew_warning_quotes_the_configured_window() -> Result<(), TestError> {
    const KEY: &str = "hmac-window-message-key";
    let srv = HepListener::spawn_with_log(
        "debug",
        &[
            "--hep-allow",
            "127.0.0.1/32",
            "--hep-auth",
            KEY,
            "--hep-auth-mode",
            "hmac",
            "--hep-hmac-window",
            "45",
        ],
    )?;
    srv.send(&hep3_sip_hmac_skewed(KEY, &invite_bytes(), 600, 0xC3)?)?;
    assert!(
        srv.wait_for_stderr("outside the 45s", test_timeout(5)),
        "the skew warning must quote the window this run enforces, not a constant"
    );
    Ok(())
}

/// A sender reaching the listener with the wrong key trips the silence
/// warning, and the warning says why nothing got through.
///
/// The defect (HEP1): every datagram that ARRIVED reset the listener's idle
/// watch, before authentication had looked at it. A sender with the wrong key
/// kept the "no packets" warning quiet for as long as it kept sending, so the
/// operator `docs/mcp-estate.md` tells to watch for that warning never saw it.
/// Sent every 50 ms — faster than the listener's 100 ms read timeout — so the
/// check must also run while refused packets keep arriving.
#[test]
fn a_sender_refused_on_every_packet_trips_the_silence_warning() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_file = dir.path().join("hep.key");
    secret_file::write(&key_file, "the-right-key\n")?;
    let srv = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-auth-file",
        key_file.to_str().ok_or("utf-8 temp path")?,
        "--hep-silence-warn",
        "1",
    ])?;
    let wrong = hep3_sip_keyed(7, "the-wrong-key", &invite_bytes())?;
    let sock = UdpSocket::bind("127.0.0.1:0")?;

    let deadline = Instant::now() + test_timeout(10);
    let mut warning = None;
    while warning.is_none() && Instant::now() < deadline {
        sock.send_to(&wrong, ("127.0.0.1", srv.port))?;
        thread::sleep(Duration::from_millis(50));
        // gate: live because the listener is still running: each pass takes what it has said so far
        while let Ok(line) = srv.stderr_rx.try_recv() {
            if line.contains("every one was refused") {
                warning = Some(line);
            }
        }
    }
    let line = warning.ok_or(
        "a sender whose every packet is refused must trip the one-second silence \
         warning, not keep it quiet",
    )?;
    assert!(
        line.contains("auth_mismatch") && line.contains("127.0.0.1"),
        "the warning must name the refusal and the peer: {line}"
    );
    assert!(
        srv.wait_for_stdout(CALL_ID, Duration::from_millis(200))
            .is_none(),
        "control: nothing with the wrong key reaches the capture"
    );
    Ok(())
}

/// `--hep-senders` is a report the run was asked for, so a roster that cannot
/// reach stdout fails the run (exit 1) rather than ending it as a success.
/// Stdout is `/dev/full`; `--no-cli-print` and `--quiet` keep everything else
/// off stdout, so the roster is the only write that can fail.
#[cfg(target_os = "linux")]
#[test]
fn a_hep_senders_roster_that_cannot_be_written_fails_the_run() -> Result<(), TestError> {
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full")?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--quiet",
            "--no-cli-print",
            "--hep-senders",
            "--count",
            "1",
        ])
        .env("SIPNAB_LOG", "info")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .tied_to_test()
        .spawn()?;
    let stderr = BufReader::new(child.stderr.take().ok_or("stderr is piped")?);
    let (port_tx, port_rx) = mpsc::channel();
    thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            if let Some(rest) = line.split("HEP listener started on ").nth(1)
                && let Some(p) = rest.trim().rsplit(':').next()
                && let Ok(p) = p.parse::<u16>()
            {
                let _ = port_tx.send(p);
            }
        }
    });
    let port = port_rx
        .recv_timeout(test_timeout(10))
        .map_err(|e| format!("the listener reports its port: {e:?}"))?;
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.send_to(&hep3_sip(&invite_bytes())?, ("127.0.0.1", port))?;

    let deadline = Instant::now() + test_timeout(15);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the run did not end after --count 1"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        status.code(),
        Some(1),
        "a roster that could not be written must fail the run"
    );
    Ok(())
}

/// `--hep-senders --json` ends a headless run with the roster: two senders
/// with the right key (capture ids 7 and 9) as two entries with their own
/// counts, and a sender with the wrong key as a refused source under
/// `auth_mismatch` — never as a sender. The object validates against the
/// schema the MCP tool advertises for the same shape.
#[cfg(feature = "mcp")]
#[test]
fn hep_senders_reports_who_fed_the_listener_and_who_it_refused() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key_file = dir.path().join("hep.key");
    secret_file::write(&key_file, "the-right-key\n")?;
    let srv = HepListener::spawn(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-auth-file",
        key_file.to_str().ok_or("utf-8 temp path")?,
        "--hep-senders",
        "--count",
        "7",
    ])?;
    let payload = invite_bytes();
    let sends = [
        hep3_sip_keyed(7, "the-right-key", &payload)?,
        hep3_sip_keyed(9, "the-right-key", &payload)?,
        hep3_sip_keyed(7, "the-right-key", &payload)?,
        hep3_sip_keyed(5, "the-wrong-key", &payload)?,
        hep3_sip_keyed(9, "the-right-key", &payload)?,
        hep3_sip_keyed(7, "the-right-key", &payload)?,
        hep3_sip_keyed(5, "the-wrong-key", &payload)?,
    ];
    for datagram in &sends {
        srv.send(datagram)?;
        thread::sleep(Duration::from_millis(20));
    }
    let line = srv
        .wait_for_stdout("\"senders\"", test_timeout(15))
        .ok_or("--hep-senders --json must print the roster as its last stdout line")?;
    let report: serde_json::Value = serde_json::from_str(&line)?;

    let senders: Vec<(String, u64)> = report["senders"]
        .as_array()
        .ok_or("senders array")?
        .iter()
        .map(|s| {
            (
                s["source"].as_str().unwrap_or_default().to_string(),
                s["packets"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        senders,
        vec![
            ("hep:7@127.0.0.1".to_string(), 3),
            ("hep:9@127.0.0.1".to_string(), 2)
        ],
        "two senders, each with its own count, and no entry for the wrong key: {report}"
    );
    assert_eq!(report["trust"], "shared_secret_plain");
    assert_eq!(report["packets_received"], 7);
    assert_eq!(report["refused_by_reason"]["auth_mismatch"], 2);
    let refused = report["refused_sources"]
        .as_array()
        .ok_or("refused array")?;
    assert_eq!(refused.len(), 1, "{report}");
    assert_eq!(refused[0]["peer"], "127.0.0.1");
    assert_eq!(refused[0]["by_reason"]["auth_mismatch"], 2);

    let schema = serde_json::to_value(rmcp::schemars::schema_for!(
        sipnab::output::model::HepSendersReport
    ))?;
    let validator = jsonschema::validator_for(&schema)?;
    if let Err(e) = validator.validate(&report) {
        return Err(
            format!("--hep-senders --json does not match its schema: {e}\n{report:#}").into(),
        );
    }
    Ok(())
}

// ── Fake IP protocol numbers from OpenSIPS / Kamailio (issue #301) ─────

/// A HEP3 datagram carrying `payload` whose IP protocol chunk (0x0002) says
/// `ip_proto`, the way OpenSIPS `tracer` and Kamailio `siptrace` stamp a
/// decrypted TLS (22) or WebSocket (50) message.
///
/// Built with the production encoder, then the one byte of the 0x0002 chunk is
/// rewritten: the encoder derives that byte from a real transport and cannot
/// produce the fake numbers, which is correct for a sender.
fn hep3_with_ip_proto(ip_proto: u8, payload: &[u8]) -> Result<Vec<u8>, TestError> {
    hep3_with_ip_proto_on(ip_proto, (5061, 5061), payload)
}

/// [`hep3_with_ip_proto`] with the inner SIP ports the HEP chunks assert.
fn hep3_with_ip_proto_on(
    ip_proto: u8,
    (sport, dport): (u16, u16),
    payload: &[u8],
) -> Result<Vec<u8>, TestError> {
    let ep = HepEndpoint {
        src_addr: "192.0.2.10".parse()?,
        dst_addr: "192.0.2.20".parse()?,
        src_port: sport,
        dst_port: dport,
        transport: sipnab::net::TransportProto::Udp,
    };
    let mut datagram = build_hep_v3(&ep, Utc::now(), HepProtocol::Sip, 0, None, payload);
    // vendor 0x0000, type 0x0002, length 7, then the protocol byte.
    let chunk = [0u8, 0, 0, 2, 0, 7];
    let at = datagram
        .windows(chunk.len())
        .position(|w| w == chunk)
        .ok_or("the encoder always writes an IP protocol chunk")?;
    datagram[at + chunk.len()] = ip_proto;
    assert_eq!(
        parse_hep(&datagram)?.ip_protocol,
        ip_proto,
        "the patched chunk must be the one the listener reads"
    );
    Ok(datagram)
}

/// A decrypted INVITE whose top Via names `via` and whose Call-ID is `call_id`.
fn traced_invite(via: &str, call_id: &str) -> Vec<u8> {
    format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/{via} 192.0.2.10:5061;branch=z9hG4bK{call_id}\r\n\
         From: <sip:alice@example.com>;tag=1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// **Decrypted TLS and WebSocket legs traced by OpenSIPS or Kamailio are SIP,
/// not undecodable frames** (issue #301, reported by Giovanni Maruzzelli).
///
/// The datagrams reproduce what a lab running OpenSIPS 4.0.1 and Kamailio
/// 6.0.1 put on the wire: OpenSIPS's TLS (22) and WSS (50), Kamailio's WS and
/// WSS (22), Kamailio's reply to a WS client (6, sent from the TCP socket the
/// connection rides), and a number no tracer uses (99). The first five surface
/// as SIP messages with the transport their Via names; only 99 is left in the
/// NOT DECODED notice, by number.
#[test]
fn hep_fake_ip_protocols_from_proxy_tracers_are_decoded() -> Result<(), TestError> {
    let sends = [
        (22u8, "TLS", "hep301-opensips-tls@192.0.2.10", Some("TLS")),
        (50, "WSS", "hep301-opensips-wss@192.0.2.10", Some("WSS")),
        (22, "WS", "hep301-kamailio-ws@192.0.2.10", Some("WS")),
        (22, "WSS", "hep301-kamailio-wss@192.0.2.10", Some("WSS")),
        (6, "WS", "hep301-kamailio-ws-reply@192.0.2.10", Some("WS")),
        (99, "TLS", "hep301-unknown@192.0.2.10", None),
    ];
    let count = sends.len().to_string();
    let srv = HepListener::spawn_reporting(&["--hep-allow", "127.0.0.1/32", "--count", &count])?;
    for (proto, via, call_id, _) in sends {
        srv.send(&hep3_with_ip_proto(proto, &traced_invite(via, call_id))?)?;
        thread::sleep(Duration::from_millis(20));
    }

    // `--count` ends the run once the last datagram is read, which closes
    // both streams; draining them to the end collects the summary too.
    let (stdout, stderr) = drain_until_exit(&srv);
    for (proto, via, call_id, want) in sends {
        assert_eq!(
            transport_of(&stdout, call_id).as_deref(),
            want,
            "HEP protocol {proto} with Via {via}: {stdout:#?}"
        );
    }

    assert!(
        stderr.contains("6 packets captured, 5 SIP messages"),
        "five of the six datagrams are SIP messages: {stderr}"
    );
    let not_decoded = stderr
        .lines()
        .find(|l| l.starts_with("NOT DECODED:"))
        .ok_or_else(|| format!("the unknown protocol must still be reported: {stderr}"))?;
    assert!(
        not_decoded.starts_with("NOT DECODED: 1 of 6 frame(s)"),
        "only the unknown protocol is undecodable: {not_decoded}"
    );
    assert!(not_decoded.contains("IP protocol 99"), "{not_decoded}");
    for gone in ["IP protocol 22", "IP protocol 50"] {
        assert!(
            !not_decoded.contains(gone),
            "{gone} is decoded now: {not_decoded}"
        );
    }
    Ok(())
}

/// **`--hep-parse` reads HEP out of a capture file by the rule `-L` uses.**
///
/// A pcap of HEP3 datagrams on UDP/9060, as a mirror port or a `tcpdump` of a
/// collector link records them. `--hep-parse` unwrapped each one and labeled
/// the message UDP whatever the IP protocol chunk said, so the same OpenSIPS
/// or Kamailio feed read TLS through `-L` and UDP from a file. Every message
/// with a transport the rule names must surface with that name, and the one
/// number no tracer uses must be counted NOT DECODED by number, as on `-L`.
#[test]
fn hep_parse_reads_the_transport_by_the_listener_rule() -> Result<(), TestError> {
    let sends = [
        (22u8, "TLS", "hep301-file-tls@192.0.2.10", Some("TLS")),
        (50, "WSS", "hep301-file-wss@192.0.2.10", Some("WSS")),
        (6, "WS", "hep301-file-ws-reply@192.0.2.10", Some("WS")),
        (6, "TCP", "hep301-file-tcp@192.0.2.10", Some("TCP")),
        (17, "UDP", "hep301-file-udp@192.0.2.10", Some("UDP")),
        (99, "TLS", "hep301-file-unknown@192.0.2.10", None),
    ];
    let frames: Vec<Vec<u8>> = sends
        .iter()
        .map(|&(proto, via, call_id, _)| {
            let hep = hep3_with_ip_proto(proto, &traced_invite(via, call_id))?;
            // HEP rides UDP/9060 by convention.
            Ok::<_, TestError>(pcap_build::udp_frame(
                [10, 1, 0, 1],
                [10, 2, 0, 1],
                40000,
                9060,
                &hep,
            ))
        })
        .collect::<Result<_, _>>()?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hep-feed.pcap");
    pcap_build::write_pcap(&path, &frames)?;

    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "-N",
            "-I",
            path.to_str().ok_or("path.to_str() was None")?,
            "--hep-parse",
            "--json",
        ])
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let stdout: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    let stderr = String::from_utf8_lossy(&out.stderr);

    for (proto, via, call_id, want) in sends {
        assert_eq!(
            transport_of(&stdout, call_id).as_deref(),
            want,
            "HEP protocol {proto} with Via {via}: {stdout:#?}\n{stderr}"
        );
    }
    let not_decoded = stderr
        .lines()
        .find(|l| l.starts_with("NOT DECODED:"))
        .ok_or_else(|| format!("the unknown protocol must be reported: {stderr}"))?;
    assert!(
        not_decoded.contains("no transport (IP protocol 99) (1)"),
        "{not_decoded}"
    );
    for gone in ["IP protocol 22", "IP protocol 50", "IP protocol 6)"] {
        assert!(!not_decoded.contains(gone), "{gone}: {not_decoded}");
    }
    Ok(())
}

// ── --portrange does not gate HEP input (issue #301) ────────────────────

/// Inner SIP ports outside the default `--portrange` (5060-5061), as a proxy
/// listening on 7060 reports its legs.
const OFF_RANGE: (u16, u16) = (7060, 7061);

/// **`-L` analyzes a HEP message whatever its inner SIP ports are.**
///
/// `--portrange` exists to pick SIP out of a capture that holds everything,
/// the file-reading stand-in for the BPF filter a live capture applies. A
/// HEP sender already chose what to send, and its ports are asserted in HEP
/// chunks, not captured. The gate still applied, so a proxy tracing SIP on
/// 7060 fed a listener that analyzed none of it and said "NOT ANALYZED ...
/// Re-run with --portrange 1-65535".
#[test]
fn hep_listen_analyzes_sip_outside_the_portrange() -> Result<(), TestError> {
    let srv = HepListener::spawn_reporting(&["--hep-allow", "127.0.0.1/32", "--count", "1"])?;
    let call_id = "hep301-portrange-listen@192.0.2.10";
    srv.send(&hep3_with_ip_proto_on(
        17,
        OFF_RANGE,
        &traced_invite("UDP", call_id),
    )?)?;
    let (stdout, stderr) = drain_until_exit(&srv);
    assert_eq!(
        transport_of(&stdout, call_id).as_deref(),
        Some("UDP"),
        "{stdout:#?}\n{stderr}"
    );
    assert!(!stderr.contains("NOT ANALYZED"), "{stderr}");
    Ok(())
}

/// **`--hep-parse` does the same for HEP read out of a capture file**, and a
/// captured frame beside it on the same off-range ports is still gated and
/// counted: the gate is unchanged for what sipnab itself captured.
#[test]
fn hep_parse_analyzes_hep_outside_the_portrange_and_still_gates_the_wire() -> Result<(), TestError>
{
    let hep_call = "hep301-portrange-parse@192.0.2.10";
    let wire_call = "hep301-portrange-wire@10.1.0.1";
    let hep = hep3_with_ip_proto_on(17, OFF_RANGE, &traced_invite("UDP", hep_call))?;
    let frames = vec![
        pcap_build::udp_frame([10, 1, 0, 1], [10, 2, 0, 1], 40000, 9060, &hep),
        pcap_build::udp_frame(
            [10, 1, 0, 1],
            [10, 2, 0, 1],
            OFF_RANGE.0,
            OFF_RANGE.1,
            &traced_invite("UDP", wire_call),
        ),
    ];
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hep-off-range.pcap");
    pcap_build::write_pcap(&path, &frames)?;

    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "-N",
            "-I",
            path.to_str().ok_or("path.to_str() was None")?,
            "--hep-parse",
            "--json",
        ])
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let stdout: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(
        transport_of(&stdout, hep_call).as_deref(),
        Some("UDP"),
        "the HEP message is analyzed: {stdout:#?}\n{stderr}"
    );
    assert_eq!(
        transport_of(&stdout, wire_call),
        None,
        "the captured frame is still gated: {stdout:#?}"
    );
    let not_analyzed = stderr
        .lines()
        .find(|l| l.contains("NOT ANALYZED"))
        .ok_or_else(|| format!("the gated wire frame must be counted: {stderr}"))?;
    assert!(
        not_analyzed.contains("NOT ANALYZED: 1 further SIP message(s)"),
        "exactly the one wire frame, never the HEP message: {not_analyzed}"
    );
    Ok(())
}

/// **A HEP message marked TCP is a SIP message, not a lost segment.**
///
/// Before this, HEP IP protocol 6 went to the TCP reassembler, which needs a
/// sequence number HEP does not carry, and the message vanished without being
/// counted anywhere: `N packets captured, 0 SIP messages`, and no NOT DECODED
/// line to explain it. OpenSIPS and Kamailio both send 6 for every TCP leg.
#[test]
fn hep_tcp_messages_are_decoded_whole() -> Result<(), TestError> {
    let srv = HepListener::spawn_reporting(&["--hep-allow", "127.0.0.1/32", "--count", "2"])?;
    for call_id in ["hep-tcp-1@192.0.2.10", "hep-tcp-2@192.0.2.10"] {
        srv.send(&hep3_with_ip_proto(6, &traced_invite("TCP", call_id))?)?;
        thread::sleep(Duration::from_millis(20));
    }
    let (stdout, stderr) = drain_until_exit(&srv);
    for call_id in ["hep-tcp-1@192.0.2.10", "hep-tcp-2@192.0.2.10"] {
        assert_eq!(
            transport_of(&stdout, call_id).as_deref(),
            Some("TCP"),
            "{call_id}: {stdout:#?}\n{stderr}"
        );
    }
    assert!(
        stderr.contains("2 packets captured, 2 SIP messages"),
        "both datagrams are SIP messages: {stderr}"
    );
    assert!(!stderr.contains("NOT DECODED"), "{stderr}");
    Ok(())
}

/// Read a `--count` listener's stdout and stderr to the end of its run.
///
/// # Returns
/// The stdout lines, and stderr joined into one string.
fn drain_until_exit(srv: &HepListener) -> (Vec<String>, String) {
    let deadline = Instant::now() + test_timeout(15);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut open = (true, true);
    while (open.0 || open.1) && Instant::now() < deadline {
        match srv.stdout_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => stdout.push(line),
            Err(mpsc::RecvTimeoutError::Disconnected) => open.0 = false,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        match srv.stderr_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => stderr.push(line),
            Err(mpsc::RecvTimeoutError::Disconnected) => open.1 = false,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    assert!(
        !open.0 && !open.1,
        "--count did not end the run: {stderr:#?}"
    );
    (stdout, stderr.join("\n"))
}

/// The `transport` of the `--json` message line whose Call-ID is `call_id`.
fn transport_of(stdout: &[String], call_id: &str) -> Option<String> {
    stdout.iter().find_map(|line| {
        let v: serde_json::Value = serde_json::from_str(line).ok()?;
        (v["call_id"] == call_id).then(|| v["transport"].as_str().unwrap_or("").to_string())
    })
}

// ── HEP v1/v2: captagent's `hep_hdr` layout ──────────────────────────────

/// One HEP v2 datagram written byte by byte as captagent's `send_hepv2`
/// (`src/modules/transport/hep/transport_hep.c`) writes it on a little-endian
/// Linux host, with no help from sipnab's own code:
///
/// * `struct hep_hdr`: version 2, header length (8 + the address block),
///   family (2 for IPv4, 10 for IPv6), IP protocol, ports big-endian.
/// * `struct hep_iphdr` or `struct hep_ip6hdr`: source, then destination.
/// * `struct hep_timehdr`: `tv_sec`, `tv_usec` and `captid` in the host's
///   (little-endian) order, padded to 12 bytes.
/// * The payload.
fn reference_hep_v2(
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    ip_protocol: u8,
    (tv_sec, tv_usec, captid): (u32, u32, u16),
    payload: &[u8],
) -> Result<Vec<u8>, TestError> {
    let mut addrs = Vec::new();
    let family = match (src.ip(), dst.ip()) {
        (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
            addrs.extend_from_slice(&s.octets());
            addrs.extend_from_slice(&d.octets());
            2u8
        }
        (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
            addrs.extend_from_slice(&s.octets());
            addrs.extend_from_slice(&d.octets());
            10u8
        }
        _ => return Err("source and destination of one family".into()),
    };
    let header_len = u8::try_from(8 + addrs.len())?;
    let mut d = vec![2u8, header_len, family, ip_protocol];
    d.extend_from_slice(&src.port().to_be_bytes());
    d.extend_from_slice(&dst.port().to_be_bytes());
    d.extend_from_slice(&addrs);
    d.extend_from_slice(&tv_sec.to_le_bytes());
    d.extend_from_slice(&tv_usec.to_le_bytes());
    d.extend_from_slice(&captid.to_le_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    Ok(d)
}

/// A HEP v2 message as these tests send it, and what `--json` must report.
struct V2Case {
    call_id: &'static str,
    src: &'static str,
    dst: &'static str,
    ip_protocol: u8,
    transport: &'static str,
}

/// The two v2 messages the binary-level tests carry: IPv4 over UDP and IPv6
/// over TCP, each with the same carried time.
const V2_CASES: [V2Case; 2] = [
    V2Case {
        call_id: "hep-v2-ipv4@192.0.2.10",
        src: "192.0.2.10:5060",
        dst: "198.51.100.20:5080",
        ip_protocol: 17,
        transport: "UDP",
    },
    V2Case {
        call_id: "hep-v2-ipv6@2001:db8::10",
        src: "[2001:db8::10]:5062",
        dst: "[2001:db8:1::20]:5064",
        ip_protocol: 6,
        transport: "TCP",
    },
];

/// The time every v2 test datagram carries: 2023-11-14T22:13:20.123456Z.
const V2_TIME: (u32, u32, u16) = (1_700_000_000, 123_456, 0x0102);

/// The v2 datagram for `case`.
fn v2_datagram(case: &V2Case) -> Result<Vec<u8>, TestError> {
    let via = case.transport;
    let msg = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/{via} {src};branch=z9hG4bKv2\r\n\
         From: <sip:alice@example.com>;tag=1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n",
        src = case.src,
        call_id = case.call_id,
    );
    reference_hep_v2(
        case.src.parse()?,
        case.dst.parse()?,
        case.ip_protocol,
        V2_TIME,
        msg.as_bytes(),
    )
}

/// Assert that the `--json` message line `line` reports `case` with the
/// addresses, ports, transport and time its HEP v2 header carries.
fn assert_v2_reported(case: &V2Case, line: &str) -> Result<(), TestError> {
    let v: serde_json::Value = serde_json::from_str(line)?;
    let src: std::net::SocketAddr = case.src.parse()?;
    let dst: std::net::SocketAddr = case.dst.parse()?;
    assert_eq!(v["call_id"], case.call_id, "{line}");
    assert_eq!(v["src"], src.ip().to_string(), "{line}");
    assert_eq!(v["src_port"], src.port(), "{line}");
    assert_eq!(v["dst"], dst.ip().to_string(), "{line}");
    assert_eq!(v["dst_port"], dst.port(), "{line}");
    assert_eq!(v["transport"], case.transport, "{line}");
    let ts = chrono::DateTime::parse_from_rfc3339(v["timestamp"].as_str().ok_or("timestamp")?)?;
    assert_eq!(
        (ts.timestamp(), ts.timestamp_subsec_micros()),
        (1_700_000_000, 123_456),
        "the time the v2 time header carries: {line}"
    );
    Ok(())
}

/// **`-E` reads a HEP v2 capture by the reference layout.** A capture file
/// holding captagent-layout HEP v2 datagrams, read with `--hep-parse`,
/// reports each call with the addresses, ports and transport its header
/// carries and the time its time header carries. The parser used to read
/// the ports as addresses and the family and protocol bytes as ports.
#[test]
fn hep_parse_reads_hep_v2_by_the_reference_layout() -> Result<(), TestError> {
    let frames: Vec<Vec<u8>> = V2_CASES
        .iter()
        .map(|case| {
            Ok::<_, TestError>(pcap_build::udp_frame(
                [192, 0, 2, 50],
                [192, 0, 2, 60],
                40000,
                9060,
                &v2_datagram(case)?,
            ))
        })
        .collect::<Result<_, _>>()?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hep-v2.pcap");
    pcap_build::write_pcap(&path, &frames)?;

    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args([
            "-N",
            "-I",
            path.to_str().ok_or("path.to_str() was None")?,
            "-E",
            "--json",
            "--no-config",
        ])
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for case in &V2_CASES {
        let line = stdout
            .lines()
            .find(|l| l.contains(case.call_id))
            .ok_or_else(|| format!("{} must be reported:\n{stdout}", case.call_id))?;
        assert_v2_reported(case, line)?;
    }
    Ok(())
}

/// **`-L` reads a HEP v2 datagram by the reference layout**, with the same
/// result as `-E` reading it from a file.
#[test]
fn hep_listen_reads_hep_v2_by_the_reference_layout() -> Result<(), TestError> {
    let srv = HepListener::spawn(&["--hep-allow", "127.0.0.1/32"])?;
    for case in &V2_CASES {
        srv.send(&v2_datagram(case)?)?;
        let line = srv
            .wait_for_stdout(case.call_id, test_timeout(5))
            .ok_or_else(|| format!("{} must surface on --json stdout", case.call_id))?;
        assert_v2_reported(case, &line)?;
    }
    Ok(())
}

/// A 20-datagram burst against `--hep-rate-limit 1` logs a
/// "rate limit exceeded" drop (visible at debug log level).
#[test]
fn hep_rate_limit_drops_burst() -> Result<(), TestError> {
    // rate-limit 1/s, then fire a burst well above it within the same second.
    // The drop is logged at debug level, so run the listener at debug.
    let srv = HepListener::spawn_with_log(
        "debug",
        &["--hep-allow", "127.0.0.1/32", "--hep-rate-limit", "1"],
    )?;
    for _ in 0..20 {
        srv.send(&hep3_sip(&invite_bytes())?)?;
    }
    assert!(
        srv.wait_for_stderr("rate limit exceeded", test_timeout(5)),
        "a burst above --hep-rate-limit must log a drop"
    );
    Ok(())
}

/// `--hep-send` forwards fixture SIP to a collector UDP socket, and the first
/// received datagram starts with the `HEP3` magic.
#[test]
fn hep_send_forwards_captured_sip_as_hep3() -> Result<(), TestError> {
    // Bind a collector UDP socket; have sipnab forward a fixture's SIP to it.
    let collector = UdpSocket::bind("127.0.0.1:0")?;
    collector.set_read_timeout(Some(test_timeout(5)))?;
    let target = format!("127.0.0.1:{}", collector.local_addr()?.port());

    let pcap = format!(
        "{}/tests/fixtures/sip_call.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut sender = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    let mut child = sender
        .args(["-N", "-I", &pcap, "--hep-send", &target, "--quiet"])
        .env("SIPNAB_LOG", "warn")
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .tied_to_test()
        .spawn()?;

    let mut buf = [0u8; 65535];
    let (n, _from) = collector.recv_from(&mut buf)?;
    assert!(n >= 6, "datagram too short to be HEP3");
    assert_eq!(&buf[..4], b"HEP3", "forwarded datagram must be HEP3");

    let _ = terminate(&mut child);
    Ok(())
}

/// Run `sipnab -N -I <fixture> --hep-send <target>` plus `extra` to its end.
///
/// # Returns
///
/// `(exit code, stderr)`.
fn hep_send_run(target: &str, extra: &[&str]) -> Result<(Option<i32>, String), TestError> {
    let pcap = format!(
        "{}/tests/fixtures/sip_call.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", &pcap, "--hep-send", target, "--quiet"])
        .args(extra)
        .env("SIPNAB_LOG", "warn")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()?;
    Ok((
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// A `--hep-send` whose sender cannot start fails the run, exit 2, with the
/// reason on stderr. It used to log the error and exit 0, so
/// `sipnab ... --hep-send collector && echo forwarded` printed `forwarded`
/// with nothing sent: the operator asked for forwarding and the exit status
/// said they had it. `--metrics` and `--api` already refuse the same way.
///
/// Two causes: a TCP collector that refuses the connection, and a host name
/// that does not resolve. Both are found before the first packet.
#[test]
fn a_hep_sender_that_cannot_start_fails_the_run() -> Result<(), TestError> {
    // A port nothing listens on, held for the whole test so no other test can
    // be handed the number and listen on it.
    let closed = ports::refused_tcp_port()?;
    let target = closed.addr().to_string();
    for (target, extra, what) in [
        (
            target.as_str(),
            &["--hep-send-transport", "tcp"][..],
            "a refused TCP connection",
        ),
        (
            "collector.invalid:9060",
            &[][..],
            "a name that does not resolve",
        ),
    ] {
        let (code, stderr) = hep_send_run(target, extra)?;
        assert_eq!(
            code,
            Some(2),
            "{what} must fail the run with exit 2, got {code:?}:\n{stderr}"
        );
        assert!(
            stderr.contains("HEP sender") && stderr.contains(target),
            "{what}: the error names the sender and the destination:\n{stderr}"
        );
    }
    Ok(())
}

/// The negative control: a sender that starts still exits 0, so the fix did
/// not turn every `--hep-send` run into a failure.
#[test]
fn a_hep_sender_that_starts_still_exits_zero() -> Result<(), TestError> {
    let collector = UdpSocket::bind("127.0.0.1:0")?;
    let target = format!("127.0.0.1:{}", collector.local_addr()?.port());
    let (code, stderr) = hep_send_run(&target, &[])?;
    assert_eq!(code, Some(0), "a working sender exits 0:\n{stderr}");
    Ok(())
}

/// A `--hep-send` run ends by saying what it exported: how many packets,
/// how many failed and why, over which transport, and what "sent" means
/// there. Before this a failed forward was one `debug!` line, so an agent
/// whose collector was gone reported nothing wrong at the default level.
#[test]
fn hep_send_reports_its_exports_at_the_end_of_the_run() -> Result<(), TestError> {
    let collector = UdpSocket::bind("127.0.0.1:0")?;
    let target = format!("127.0.0.1:{}", collector.local_addr()?.port());
    let pcap = format!(
        "{}/tests/fixtures/sip_call.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "-I", &pcap, "--hep-send", &target])
        .env("SIPNAB_LOG", "info")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .find(|l| l.contains(&format!("HEP export to {target} over udp")))
        .ok_or_else(|| format!("no end-of-run export line in:\n{stderr}"))?;
    assert!(line.contains("none failed"), "{line}");
    assert!(line.contains("UDP reports no delivery"), "{line}");
    let sent: u64 = line
        .split_once("over udp: ")
        .and_then(|(_, rest)| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("no packet count in: {line}"))?;
    assert!(sent > 0, "the capture's SIP was forwarded: {line}");
    Ok(())
}

/// `--hep-send` on a TCP trunk stamps every SIP datagram with IP protocol
/// 6, through the real binary and the real batch loop.
///
/// The unit tests in `capture::hep` pin `HepSender::forward_parsed`. This
/// pins that the loop hands it the packet the pipeline delivered, because the
/// literal `TransportProto::Udp` that recorded a TCP trunk as UDP lived in
/// that loop, nine hundred lines long, where no unit test could see it.
#[test]
fn hep_send_stamps_tcp_sip_as_ip_protocol_6() -> Result<(), TestError> {
    let collector = UdpSocket::bind("127.0.0.1:0")?;
    collector.set_read_timeout(Some(test_timeout(5)))?;
    let target = format!("127.0.0.1:{}", collector.local_addr()?.port());

    // INVITE, ACK and BYE from the client, a 200 from the far side, all over
    // one TCP connection with PSH on every segment.
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("tcp_trunk.pcap");
    pcap_build::write_pcap(
        &pcap,
        &pcap_build::tcp_sip_call_with_body("tcp-trunk-1", 40, true),
    )?;

    let mut sender = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    let mut child = sender
        .args([
            "-N",
            "-I",
            pcap.to_str().ok_or("pcap.to_str() was None")?,
            "--hep-send",
            &target,
            "--quiet",
        ])
        .env("SIPNAB_LOG", "warn")
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .tied_to_test()
        .spawn()?;

    let mut buf = [0u8; 65535];
    let mut sip_datagrams = 0;
    while let Ok((n, _from)) = collector.recv_from(&mut buf) {
        let pkt = parse_hep(&buf[..n])?;
        if pkt.protocol != HepProtocol::Sip {
            continue;
        }
        sip_datagrams += 1;
        assert_eq!(
            pkt.ip_protocol, 6,
            "SIP from a TCP trunk reached the collector stamped IP protocol {}: the \
             forwarding loop recorded the trunk as UDP",
            pkt.ip_protocol
        );
        if sip_datagrams == 4 {
            break;
        }
    }
    assert!(
        sip_datagrams >= 1,
        "control: no SIP datagram reached the collector, so nothing above was checked"
    );

    let _ = terminate(&mut child);
    Ok(())
}

// ── --hep-send through a collector outage ──────────────────────────────

/// An INVITE whose Call-ID is `call_id`.
fn invite_with_call_id(call_id: &str) -> Vec<u8> {
    format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{call_id}\r\n\
         From: <sip:alice@example.com>;tag=1\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A TCP socket with `SO_REUSEPORT`, so a second one can hold a collector's
/// port bound while the first still listens.
fn reuse_port_socket() -> Result<socket2::Socket, TestError> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.set_reuse_port(true)?;
    Ok(socket)
}

/// A TCP collector listening on loopback, and its address.
fn collector_listening() -> Result<(std::net::TcpListener, String), TestError> {
    let listening = reuse_port_socket()?;
    listening.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())?;
    listening.listen(16)?;
    let listener = std::net::TcpListener::from(listening);
    let addr = listener.local_addr()?.to_string();
    Ok((listener, addr))
}

/// Accept the sender's connection on `listener` within the deadline.
fn accept_sender(listener: &std::net::TcpListener) -> Result<std::net::TcpStream, TestError> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + test_timeout(30);
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                return Ok(s);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("sipnab never connected to the collector".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("accept: {e}").into()),
        }
    }
}

/// Take the collector down: close the sender's connection and the listener,
/// with the port held bound and NOT listening, so every redial is refused
/// and no parallel test can take the number before [`collector_up`].
///
/// Both are shut down rather than only dropped: a child process another test
/// is starting may hold copies of them, and a dropped listener would go on
/// listening through that copy (see `support/socket_close.rs`).
fn collector_down(
    listener: std::net::TcpListener,
    conn: std::net::TcpStream,
) -> Result<socket2::Socket, TestError> {
    let hold = reuse_port_socket()?;
    hold.bind(&listener.local_addr()?.into())?;
    socket_close::close_stream(conn);
    socket_close::close_listener(listener);
    Ok(hold)
}

/// Bring the collector up again and accept the sender's connection.
fn collector_up(hold: socket2::Socket) -> Result<std::net::TcpStream, TestError> {
    hold.listen(16)?;
    let listener: std::net::TcpListener = hold.into();
    accept_sender(&listener)
}

/// **A collector taken down stays down while a child process still holds a
/// copy of its sockets, and the one brought up gets every connection.**
///
/// A child that another test is starting holds a copy of every descriptor
/// this process has open, from the moment it is created until it executes
/// sipnab. Dropping a socket closes this process's descriptor, not the
/// socket: the copy keeps the old listener listening. The new listener then
/// shares the port with it, and the kernel hands about half of the
/// connections to the old one, which nobody accepts.
/// `hep_send_replays_to_a_collector_that_went_away` failed that way about
/// once in a hundred runs beside the other tests: sipnab reported the
/// collector reachable again 100 ms after the outage began, and the test
/// never saw the connection.
///
/// `try_clone` makes the copy here, so the window is open on every run.
#[cfg(target_os = "linux")]
#[test]
fn a_collector_taken_down_stays_down_while_a_child_holds_its_sockets() -> Result<(), TestError> {
    use std::io::Read;
    let (listener, dest) = collector_listening()?;
    let mut sender = std::net::TcpStream::connect(&dest)?;
    let conn = accept_sender(&listener)?;
    let child_copy = (listener.try_clone()?, conn.try_clone()?);
    let hold = collector_down(listener, conn)?;

    sender.set_read_timeout(Some(test_timeout(10)))?;
    let mut byte = [0u8; 1];
    let read = sender
        .read(&mut byte)
        .map_err(|e| format!("the sender never saw the collector close its connection: {e}"))?;
    assert_eq!(read, 0, "the collector's close is an end of stream");
    let addr: std::net::SocketAddr = dest.parse()?;
    let probe = std::net::TcpStream::connect_timeout(&addr, test_timeout(10));
    assert!(
        matches!(&probe, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
        "a collector that is down must refuse a dial: {probe:?}"
    );

    hold.listen(16)?;
    let listener: std::net::TcpListener = hold.into();
    for i in 0..20 {
        let _dial = std::net::TcpStream::connect(&dest)?;
        accept_sender(&listener)
            .map_err(|e| format!("dial {i} after the collector came up: {e}"))?;
    }
    drop(child_copy);
    Ok(())
}

/// The SIP payloads of `want` HEP packets read off a TCP collector stream.
fn hep_payloads(conn: &mut std::net::TcpStream, want: usize) -> Result<Vec<String>, TestError> {
    use std::io::Read;
    conn.set_read_timeout(Some(test_timeout(10)))?;
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    while out.len() < want {
        while buf.len() >= 6 {
            let total = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            if buf.len() < total {
                break;
            }
            let pkt = parse_hep(&buf[..total]).map_err(|e| format!("a whole HEP packet: {e:?}"))?;
            out.push(String::from_utf8_lossy(&pkt.payload).into_owned());
            buf.drain(..total);
        }
        if out.len() >= want {
            break;
        }
        let n = conn.read(&mut chunk)?;
        if n == 0 {
            return Err(format!("the stream closed after {} packet(s)", out.len()).into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Stop `srv` with SIGTERM and return the end-of-run export line.
fn stop_and_export_line(mut srv: HepListener, dest: &str) -> Result<String, TestError> {
    let status = terminate(&mut srv.child)?;
    assert_eq!(status.code(), Some(0), "sipnab must exit 0 on SIGTERM");
    let deadline = Instant::now() + test_timeout(10);
    while Instant::now() < deadline {
        match srv.stderr_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) if line.contains(&format!("HEP export to {dest} over tcp")) => {
                return Ok(line);
            }
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    Err(format!("no end-of-run export line for {dest}").into())
}

/// **A collector that goes away is retried, and gets the feed once it
/// listens again**, through the real binary: three INVITEs captured while it
/// was down arrive in the order they were captured, and the run reports them
/// replayed.
///
/// Before the sender moved off the capture thread, a failed write lost its
/// packet, and a collector that was down cost each packet a dial on the
/// capture thread.
#[test]
fn hep_send_replays_to_a_collector_that_went_away() -> Result<(), TestError> {
    let (listener, dest) = collector_listening()?;
    let srv = HepListener::spawn_reporting(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-send",
        &dest,
        "--hep-send-transport",
        "tcp",
    ])?;
    let first = accept_sender(&listener)?;
    let hold = collector_down(listener, first)?;
    let ids = ["outage-a@h", "outage-b@h", "outage-c@h"];
    for id in ids {
        srv.send(&hep3_sip(&invite_with_call_id(id))?)?;
        assert!(
            srv.wait_for_stdout(id, test_timeout(10)).is_some(),
            "control: sipnab captured {id}"
        );
    }
    let mut conn = collector_up(hold)?;
    let got = hep_payloads(&mut conn, ids.len())?;
    for (payload, id) in got.iter().zip(ids) {
        assert!(
            payload.contains(id),
            "out of order or missing: wanted {id}, got {payload}"
        );
    }
    let line = stop_and_export_line(srv, &dest)?;
    for needle in [
        "3 packet(s) sent",
        "3 replayed after an outage",
        "none dropped",
        "1 reconnect(s)",
    ] {
        assert!(line.contains(needle), "`{needle}` missing from: {line}");
    }
    Ok(())
}

/// **SIGTERM discards what is queued for an unreachable collector, and says
/// how much**: stop means stop, with no flush of residual capture data.
#[test]
fn sigterm_discards_the_hep_queue_and_reports_the_count() -> Result<(), TestError> {
    let (listener, dest) = collector_listening()?;
    let srv = HepListener::spawn_reporting(&[
        "--hep-allow",
        "127.0.0.1/32",
        "--hep-send",
        &dest,
        "--hep-send-transport",
        "tcp",
    ])?;
    let first = accept_sender(&listener)?;
    let _hold = collector_down(listener, first)?;
    for id in ["term-a@h", "term-b@h", "term-c@h", "term-d@h"] {
        srv.send(&hep3_sip(&invite_with_call_id(id))?)?;
        assert!(
            srv.wait_for_stdout(id, test_timeout(10)).is_some(),
            "control: sipnab captured {id}"
        );
    }
    let line = stop_and_export_line(srv, &dest)?;
    for needle in [
        "0 packet(s) sent",
        "4 queued",
        "4 dropped (stopped 4)",
        "0 still queued",
    ] {
        assert!(line.contains(needle), "`{needle}` missing from: {line}");
    }
    Ok(())
}

// ── -d and -L in one process (SRC1) ────────────────────────────────────

/// Whether the binary under test can open a live capture device here.
///
/// Delegates to `support::capture_probe`, which ASKS THE BINARY. This file
/// used to carry its own copy reading `/proc/self/status`, and so did
/// `integration_test.rs`: both measured the test runner's capabilities, and a
/// sipnab carrying `cap_net_raw+ep` gains the capability at exec whatever the
/// runner holds. The two copies agreed with each other and both were wrong.
fn can_live_capture() -> Option<bool> {
    support::capture_probe::can_live_capture(env!("CARGO_BIN_EXE_sipnab"))
}

/// **`-d` with `-L` runs both, and the process says so.**
///
/// This is SRC1 end to end at the process level: the two flags used to parse
/// happily together and `-d` simply won, so `sipnab -d lo -L 127.0.0.1:9060`
/// bound no HEP socket and printed nothing about it — an operator's belief that
/// a listener was up went uncontradicted for the life of the run. Raised by Dan
/// Jenkins ([@danjenkins](https://github.com/danjenkins)) from OpenSIPS
/// deployment experience.
///
/// The startup line is asserted unconditionally because it is emitted by
/// `plan()`, before any device is opened, so it holds with or without capture
/// privileges. What follows the line is split on the probed capability rather
/// than accepting either outcome: with privileges both members open and the
/// mirrored INVITE surfaces on stdout; without them the interface member fails
/// and takes the whole session down, which is the one-fails-all rule a
/// composite inherits from `--multi-device`.
#[test]
fn a_live_device_and_a_hep_listener_run_in_one_process() -> Result<(), TestError> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    cmd.args([
        "-N",
        "-d",
        "lo",
        "--hep-listen",
        "127.0.0.1:0",
        "--json",
        "--quiet",
        "--duration",
        "3s",
        // Media ports only: the mirror already carries the signaling, and
        // without this the interface member would capture the same messages a
        // second time (see the composite filter warning).
        "udp portrange 10000-20000",
    ]);
    cmd.env("SIPNAB_LOG", "info");
    cmd.env("NO_COLOR", "1");
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.tied_to_test().spawn()?;
    let stdout_rx = line_reader(child.stdout.take().ok_or("stdout")?);
    let stderr_rx = line_reader(child.stderr.take().ok_or("stderr")?);

    // Collect stderr until the process ends or the deadline passes, scraping
    // the composite announcement and the bound HEP port out of it.
    let deadline = Instant::now() + test_timeout(20);
    let mut stderr_lines: Vec<String> = Vec::new();
    let mut hep_port: Option<u16> = None;
    let mut announced = false;
    while Instant::now() < deadline {
        match stderr_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                if line.contains("Capturing from two sources in one process") {
                    announced = true;
                }
                if let Some(rest) = line.split("HEP listener started on ").nth(1)
                    && let Some(p) = rest.trim().rsplit(':').next()
                    && let Ok(p) = p.parse::<u16>()
                {
                    hep_port = Some(p);
                }
                stderr_lines.push(line);
            }
            Err(_) => {
                if announced && (hep_port.is_some() || child.try_wait().ok().flatten().is_some()) {
                    break;
                }
            }
        }
    }
    let log = stderr_lines.join("\n");

    assert!(
        announced,
        "a two-source run must announce itself: an operator reading a log has \
         no other way to tell which run they are looking at.\n{log}"
    );
    assert!(
        log.contains("device 'lo'") && log.contains("HEP listener 127.0.0.1:"),
        "the announcement must name BOTH members:\n{log}"
    );

    match can_live_capture() {
        // Privileged: both members opened, and the HEP member accepts.
        Some(true) => {
            let port = hep_port.ok_or_else(|| {
                let _ = child.kill();
                format!("the HEP member must bind and report its port:\n{log}")
            })?;
            let sock = UdpSocket::bind("127.0.0.1:0")?;
            sock.send_to(&hep3_sip(&invite_bytes())?, ("127.0.0.1", port))?;

            let found = {
                let deadline = Instant::now() + test_timeout(10);
                let mut hit = false;
                while Instant::now() < deadline {
                    if let Ok(line) = stdout_rx.recv_timeout(Duration::from_millis(100))
                        && line.contains(CALL_ID)
                    {
                        hit = true;
                        break;
                    }
                }
                hit
            };
            assert!(
                found,
                "the HEP member must deliver signaling while the interface \
                 member holds the capture open — that pair is the whole \
                 feature:\n{log}"
            );
        }
        // Unprivileged: the interface member cannot open, and one member
        // failing dooms the session rather than leaving a half-capture that
        // silently covers only the HEP side.
        Some(false) => {
            let status = {
                let deadline = Instant::now() + test_timeout(20);
                let mut seen = None;
                while Instant::now() < deadline {
                    if let Ok(Some(s)) = child.try_wait() {
                        seen = Some(s);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                seen
            };
            let status = status.ok_or_else(|| {
                let _ = child.kill();
                format!("without capture rights the run must end, not hang:\n{log}")
            })?;
            assert_eq!(
                status.code(),
                Some(1),
                "a member that cannot open is an environment failure (exit 1), \
                 and it must take the whole composite down:\n{log}"
            );
        }
        None => eprintln!(
            "skipping the privileged half: cannot determine capture capability \
             (no /proc/self/status)"
        ),
    }

    let _ = terminate(&mut child);
    Ok(())
}

// ── The persistence gate covers -O ───────────────────────────────────────

#[cfg(feature = "api")]
/// One HTTP/1.1 request with a body, answering the status and the body.
fn http(addr: &str, method: &str, path: &str, body: &str) -> Result<(u16, String), TestError> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(test_timeout(10)))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer k\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default().to_string();
    Ok((status, body))
}

#[cfg(feature = "api")]
/// The synthetic INVITE, carrying `call_id` instead of [`CALL_ID`].
fn invite_for(call_id: &str) -> Vec<u8> {
    String::from_utf8_lossy(&invite_bytes())
        .replace(CALL_ID, call_id)
        .into_bytes()
}

/// `POST /v1/persistence {"enabled": false}` stops `-O` writing, and
/// `{"enabled": true}` starts it again.
///
/// The gate paused the vCon writers only, while `-O` went on writing every
/// captured packet to its pcap. The REST reference says the route stops "call
/// content reaching disk" and that a token "can stop and start recording to
/// disk", and `GET /v1/persistence` on a run with only `-O` answered
/// `authorized: false` while the pcap grew. Three calls go through a live
/// HEP listener: before the close, during it, and after the reopen. The pcap
/// holds the first and the third and not the second.
#[cfg(feature = "api")]
#[test]
fn closing_the_persistence_gate_stops_the_pcap_output() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pcap = dir.path().join("out.pcap");
    let pcap_arg = pcap.to_string_lossy().into_owned();
    let srv = HepListener::spawn(&[
        "-O",
        &pcap_arg,
        "--api",
        "127.0.0.1:0",
        "--api-plain-http",
        "--api-key",
        "k",
    ])?;
    let api = srv
        .stderr_after("REST API listening on ", test_timeout(30))
        .ok_or("the REST API never reported its address")?;

    let (status, body) = http(&api, "GET", "/v1/persistence", "")?;
    assert_eq!(status, 200, "{body}");
    let gate: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        gate,
        serde_json::json!({"authorized": true, "enabled": true}),
        "-O writes call content, so the run is authorized and writing"
    );

    let before = "persist-before@127.0.0.1";
    let during = "persist-during@127.0.0.1";
    let after = "persist-after@127.0.0.1";

    srv.send(&hep3_sip(&invite_for(before))?)?;
    assert!(
        srv.wait_for_stdout(before, test_timeout(10)).is_some(),
        "the first call reached sipnab"
    );

    let (status, body) = http(&api, "POST", "/v1/persistence", r#"{"enabled":false}"#)?;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(r#""enabled":false"#),
        "the gate closed: {body}"
    );
    srv.send(&hep3_sip(&invite_for(during))?)?;
    assert!(
        srv.wait_for_stdout(during, test_timeout(10)).is_some(),
        "the second call reached sipnab while the gate was closed"
    );

    let (status, body) = http(&api, "POST", "/v1/persistence", r#"{"enabled":true}"#)?;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains(r#""enabled":true"#),
        "the gate reopened: {body}"
    );
    srv.send(&hep3_sip(&invite_for(after))?)?;
    assert!(
        srv.wait_for_stdout(after, test_timeout(10)).is_some(),
        "the third call reached sipnab"
    );

    let status = srv.stop()?;
    assert!(status.success(), "a stopped run exits cleanly: {status}");
    let written = String::from_utf8_lossy(&std::fs::read(&pcap)?).into_owned();
    assert!(
        written.contains(before),
        "-O wrote the call before the close"
    );
    assert!(
        !written.contains(during),
        "-O wrote a call while the persistence gate was closed"
    );
    assert!(
        written.contains(after),
        "-O wrote the call after the reopen"
    );
    Ok(())
}

include!("support/child_lifetime.rs");
