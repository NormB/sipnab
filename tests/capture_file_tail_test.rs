// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a live `-O` capture owes its file: every packet captured before the
//! stop, once, in whole records, promptly, and an honest count of the rest.
//!
//! Each test captures its own UDP port on the loopback device with the real
//! binary, sends numbered datagrams, and counts the numbers in the files. A
//! test that may not capture as the user the suite runs as runs again as root
//! through `sudo`, which CI's runners have.

#![cfg(target_os = "linux")]

#[path = "support/capture_probe.rs"]
mod capture_probe;
#[path = "support/root_run.rs"]
mod root_run;
#[path = "../src/test_prereq.rs"]
mod test_prereq;

use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

type TestError = Box<dyn std::error::Error>;

const BIN: &str = env!("CARGO_BIN_EXE_sipnab");

/// A bound on waiting, not a measurement.
const PATIENCE: Duration = Duration::from_secs(60);

/// Run `body` where the binary can capture: here, or in this same test run
/// again as root.
fn live(body: fn() -> Result<(), TestError>) -> Result<(), TestError> {
    if capture_probe::can_live_capture(BIN) == Some(true) {
        return body();
    }
    as_root(body)
}

/// Run `body` as root: here when this is root, or in this same test run again.
fn as_root(body: fn() -> Result<(), TestError>) -> Result<(), TestError> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return body();
    }
    if !test_prereq::present(
        "sudo",
        test_prereq::Need::Optional(root_run::SUDO_REASON),
        root_run::sudo_probe(),
    ) {
        return Ok(());
    }
    let thread = std::thread::current();
    let name = thread.name().ok_or("a test runs on a named thread")?;
    let status = root_run::sudo()?
        .args(["env", "SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1"])
        .arg(std::env::current_exe()?)
        .args([name, "--exact", "--nocapture"])
        .status()?;
    assert!(status.success(), "{name} failed as root: {status}");
    Ok(())
}

/// A device to capture on, this host's address on it, and one to send to.
type Link = (&'static str, &'static str, &'static str);

/// The loopback device, where the kernel shows a capture each packet twice and
/// libpcap drops one of the two.
const LOOPBACK: Link = (capture_probe::probe_device(), "127.0.0.1", "127.0.0.1");

/// One live capture of one UDP port into a directory of its own.
struct Capture {
    child: Child,
    dir: tempfile::TempDir,
    /// The port captured, held so that nothing else on the host uses it and
    /// no ICMP answers the datagrams.
    _port: UdpSocket,
    sender: UdpSocket,
    /// Where the datagrams go.
    to: SocketAddr,
    sent: u32,
}

/// How a capture ended.
struct Ended {
    status: ExitStatus,
    log: String,
    took: Duration,
}

impl Capture {
    /// Start `-O <file>` with `extra` flags and wait until it captures.
    fn start(file: &str, extra: &[&str]) -> Result<Self, TestError> {
        Self::start_on(LOOPBACK, None, file, extra)
    }

    /// [`Self::start`] headless, its standard output in a file, or as a TUI on
    /// the `terminal` given.
    fn start_on(
        (device, here, there): (&str, &str, &str),
        terminal: Option<OwnedFd>,
        file: &str,
        extra: &[&str],
    ) -> Result<Self, TestError> {
        let dir = tempfile::tempdir()?;
        let port = UdpSocket::bind((here, 0))?;
        let to = SocketAddr::new(there.parse()?, port.local_addr()?.port());
        let filter = format!("udp dst port {}", port.local_addr()?.port());
        let mut command = Command::new(BIN);
        match terminal {
            Some(tty) => {
                command.stdin(tty.try_clone()?).stdout(tty);
            }
            None => {
                command
                    .args(["-N", "--no-cli-print"])
                    .stdin(Stdio::null())
                    .stdout(std::fs::File::create(dir.path().join("stdout"))?);
            }
        }
        let child = command
            .current_dir(dir.path())
            .args(["--no-config", "--no-priv-drop"])
            .args(["-d", device, "-O", file])
            .args(extra)
            .arg(filter)
            .env("SIPNAB_LOG", "info")
            .env("NO_COLOR", "1")
            .env("SIPNAB_RECORDING_LAW_ACKNOWLEDGED", "1")
            .env("TERM", "xterm")
            .stderr(std::fs::File::create(dir.path().join("log"))?)
            .tied_to_test()
            .spawn()?;
        let mut capture = Self {
            child,
            dir,
            _port: port,
            sender: UdpSocket::bind((here, 0))?,
            to,
            sent: 0,
        };
        capture.until("the capture starts", |c| {
            Ok(c.log()?.contains("Capturing on '"))
        })?;
        Ok(capture)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn log(&self) -> Result<String, TestError> {
        Ok(std::fs::read_to_string(self.path("log"))?)
    }

    /// Wait until `done`, failing when the run ends first.
    fn until(
        &mut self,
        what: &str,
        done: impl Fn(&Self) -> Result<bool, TestError>,
    ) -> Result<(), TestError> {
        let by = Instant::now() + PATIENCE;
        while !done(self)? {
            if let Some(status) = self.child.try_wait()? {
                return Err(format!("ended ({status}) before {what}:\n{}", self.log()?).into());
            }
            if Instant::now() > by {
                return Err(format!("no sign that {what}:\n{}", self.log()?).into());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }

    /// Send the next `n` numbered datagrams as fast as they go.
    fn send(&mut self, n: u32) -> Result<(), TestError> {
        for _ in 0..n {
            let mut datagram = format!("SEQ{:08}", self.sent).into_bytes();
            datagram.resize(161, b'x');
            self.sender.send_to(&datagram, self.to)?;
            self.sent += 1;
        }
        Ok(())
    }

    fn signal(&self, signal: libc::c_int) -> Result<(), TestError> {
        let pid = libc::pid_t::try_from(self.child.id())?;
        // SAFETY: plain syscall on the child this test started and has not
        // yet waited for, so the pid is still its own.
        if unsafe { libc::kill(pid, signal) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Wait for the end of the run.
    fn wait(&mut self) -> Result<Ended, TestError> {
        let began = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            if began.elapsed() > PATIENCE {
                return Err(format!("the run did not end:\n{}", self.log()?).into());
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        Ok(Ended {
            status,
            log: self.log()?,
            took: began.elapsed(),
        })
    }

    /// Stop with `signal` and wait.
    fn stop(&mut self, signal: libc::c_int) -> Result<Ended, TestError> {
        self.signal(signal)?;
        self.wait()
    }

    /// Every datagram sent is in `files` once, in order, and nothing else is.
    fn assert_all_once(&self, files: &[&str], log: &str) -> Result<(), TestError> {
        let mut found = Vec::new();
        for file in files {
            found.extend(numbers(&records(&std::fs::read(self.path(file))?)?));
        }
        let mut seen: BTreeMap<u32, u32> = BTreeMap::new();
        for n in &found {
            *seen.entry(*n).or_default() += 1;
        }
        let missing: Vec<u32> = (0..self.sent).filter(|n| !seen.contains_key(n)).collect();
        let twice: Vec<u32> = seen
            .iter()
            .filter(|(_, c)| **c > 1)
            .map(|(n, _)| *n)
            .collect();
        assert!(
            missing.is_empty() && twice.is_empty(),
            "of {} sent, {} are missing (first {:?}) and {} written twice in {files:?}:\n{log}",
            self.sent,
            missing.len(),
            missing.first(),
            twice.len(),
        );
        assert!(found.is_sorted(), "written out of order in {files:?}");
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The packet records of a capture file of either format. A file that does
/// not end where a record ends is an error.
fn records(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TestError> {
    let u32_at = |at: usize| -> Option<usize> {
        let b = bytes.get(at..at + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let mut out = Vec::new();
    if bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        let mut at = 0;
        while at < bytes.len() {
            let len = u32_at(at + 4)
                .filter(|l| *l >= 12)
                .ok_or("cut in a block header")?;
            let block = bytes.get(at..at + len).ok_or("cut inside a block")?;
            if block[0] == 6 {
                let caplen = u32_at(at + 20).ok_or("cut in a packet block")?;
                out.push(block.get(28..28 + caplen).ok_or("a bad length")?.to_vec());
            }
            at += len;
        }
    } else {
        let mut at = 24;
        bytes.get(..at).ok_or("cut in the file header")?;
        while at < bytes.len() {
            let caplen = u32_at(at + 8).ok_or("cut in a record header")?;
            let data = bytes
                .get(at + 16..at + 16 + caplen)
                .ok_or("cut inside a record")?;
            out.push(data.to_vec());
            at += 16 + caplen;
        }
    }
    Ok(out)
}

/// The number each record carries.
fn numbers(records: &[Vec<u8>]) -> Vec<u32> {
    records
        .iter()
        .filter_map(|r| {
            let at = r.windows(3).position(|w| w == b"SEQ")?;
            std::str::from_utf8(r.get(at + 3..at + 11)?)
                .ok()?
                .parse()
                .ok()
        })
        .collect()
}

/// How many whole packets a file that may still grow holds; 0 while it does
/// not exist or is caught in the middle of a write.
fn packets_in(path: &Path) -> usize {
    std::fs::read(path)
        .ok()
        .and_then(|b| records(&b).ok())
        .map_or(0, |r| r.len())
}

// ── The stop ─────────────────────────────────────────────────────────────

/// A burst, then at once the stop: every packet is in the file, for both
/// formats and both signals, and the run says so.
fn a_burst_then_a_stop() -> Result<(), TestError> {
    for (file, format) in [("a.pcap", None), ("a.pcapng", Some("--pcapng"))] {
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let mut c = Capture::start(file, format.as_slice())?;
            c.send(5_000)?;
            let end = c.stop(signal)?;
            assert!(end.status.success(), "{}:\n{}", end.status, end.log);
            c.assert_all_once(&[file], &end.log)?;
            assert!(
                end.log.contains("finished: 5000 packets, no drops"),
                "{}",
                end.log
            );
        }
    }
    Ok(())
}

#[test]
fn a_stop_right_after_a_burst_keeps_every_packet() -> Result<(), TestError> {
    live(a_burst_then_a_stop)
}

/// `--duration` and `--autostop duration` end in the same drain: what was
/// sent well before the limit is in the file, and nothing is said to be lost.
fn a_burst_before_a_limit() -> Result<(), TestError> {
    for limit in [["--duration", "2"], ["--autostop", "duration:2"]] {
        let mut c = Capture::start("a.pcap", &limit)?;
        c.send(5_000)?;
        let end = c.wait()?;
        assert!(
            end.status.success(),
            "{limit:?} {}:\n{}",
            end.status,
            end.log
        );
        c.assert_all_once(&["a.pcap"], &end.log)?;
        assert!(end.log.contains("no drops"), "{limit:?}:\n{}", end.log);
    }
    Ok(())
}

#[test]
fn a_time_limit_right_after_a_burst_keeps_every_packet() -> Result<(), TestError> {
    live(a_burst_before_a_limit)
}

/// `timeout(1)` sends the same stop twice at once; that is one stop. A second
/// one later ends the run at once, and what it leaves is counted: sent =
/// written + lost.
fn a_second_signal() -> Result<(), TestError> {
    let mut c = Capture::start("a.pcap", &[])?;
    c.send(5_000)?;
    c.signal(libc::SIGTERM)?;
    let end = c.stop(libc::SIGTERM)?;
    assert!(end.status.success(), "{}:\n{}", end.status, end.log);
    c.assert_all_once(&["a.pcap"], &end.log)?;

    // Slow enough that a second signal finds the drain still going.
    let mut c = Capture::start("b.pcap", &["--packet-buffered", "--hexdump"])?;
    c.send(100_000)?;
    c.signal(libc::SIGINT)?;
    std::thread::sleep(Duration::from_millis(250));
    let end = c.stop(libc::SIGINT)?;
    assert!(
        end.took < Duration::from_secs(2),
        "the second signal took {:?}",
        end.took
    );
    let written = numbers(&records(&std::fs::read(c.path("b.pcap"))?)?).len();
    if written < c.sent as usize && !end.log.contains("dropped by the kernel") {
        assert!(!end.log.contains("no drops"), "{}", end.log);
        let (lost, exact) = lost(&end.log)?;
        assert!(
            written + lost == c.sent as usize || (!exact && written + lost < c.sent as usize),
            "{written} written, {lost} lost, {} sent:\n{}",
            c.sent,
            end.log
        );
    }
    Ok(())
}

/// How many packets a run says the kernel dropped for want of room.
fn dropped_by_the_kernel(log: &str) -> usize {
    log.split_once(" dropped by the kernel buffer")
        .and_then(|(before, _)| before.rsplit(' ').next()?.parse().ok())
        .unwrap_or(0)
}

/// How many packets a run says are missing from its output, for any reason.
fn told(log: &str) -> usize {
    dropped_by_the_kernel(log) + lost(log).map_or(0, |(lost, _)| lost)
}

/// The sum of the counts on the line that names what was lost, and whether it
/// is all of it: a count that ran out of time is a lower bound.
fn lost(log: &str) -> Result<(usize, bool), TestError> {
    let line = log
        .lines()
        .find_map(|l| l.split_once("THIS CAPTURE IS INCOMPLETE: "))
        .ok_or("no line says what was lost")?
        .1;
    let sum = line
        .split(", ")
        .filter_map(|part| {
            let part = part.strip_prefix("at least ").unwrap_or(part);
            part.split(' ').next()?.parse::<usize>().ok()
        })
        .sum();
    Ok((sum, !line.contains("at least")))
}

#[test]
fn the_same_stop_twice_drains_and_a_later_one_ends_it() -> Result<(), TestError> {
    live(a_second_signal)
}

/// A write that fails is counted too: with nothing written, all of it is lost.
fn a_full_output() -> Result<(), TestError> {
    let mut c = Capture::start("/dev/full", &[])?;
    c.send(300)?;
    let end = c.wait()?;
    assert_eq!(end.status.code(), Some(1), "{}", end.log);
    assert!(!end.log.contains("no drops"), "{}", end.log);
    // Nothing was written, so all that was read is lost. The write can fail
    // while the last datagrams are still being sent: those were not captured.
    let read = end
        .log
        .split_once("finished: ")
        .and_then(|(_, rest)| rest.split(' ').next()?.parse::<usize>().ok())
        .ok_or("no closing line")?;
    let (lost, _) = lost(&end.log)?;
    assert!(
        read > 0 && (read..=300).contains(&lost),
        "{read} read, {lost} lost:\n{}",
        end.log
    );
    Ok(())
}

#[test]
fn a_failed_write_is_counted_and_never_no_drops() -> Result<(), TestError> {
    live(a_full_output)
}

/// A consumer that stalls after the stop, for longer than the capture buffer
/// has to stay empty, with the queue and the buffer full: the packets behind
/// it are still written, or counted.
fn a_stalled_consumer() -> Result<(), TestError> {
    for stall in [150, 400] {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("out");
        let made = Command::new("mkfifo").arg(&fifo).status()?;
        assert!(made.success(), "mkfifo: {made}");
        let name = fifo.to_str().ok_or("utf-8")?.to_string();
        // The smallest queue, so that most of the burst waits in the capture
        // buffer.
        let (go, stopped) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut out = std::fs::File::open(fifo)?;
            let mut all = Vec::new();
            // Nothing is read before the stop. After it, enough for sipnab to
            // take some of its queue between one stall and the next, so that
            // the capture thread is held in the middle of its drain.
            let _ = stopped.recv_timeout(PATIENCE);
            for _ in 0..1_200 / stall + 2 {
                (&mut out).take(300 * 1024).read_to_end(&mut all)?;
                std::thread::sleep(Duration::from_millis(stall));
            }
            out.read_to_end(&mut all)?;
            Ok(all)
        });
        let mut c = Capture::start(&name, &["--buffer-budget", "0"])?;
        c.send(40_000)?;
        c.signal(libc::SIGINT)?;
        go.send(())?;
        let end = c.wait()?;
        let written = numbers(&records(
            &reader.join().map_err(|_| "the reader panicked")??,
        )?);
        assert!(
            written.iter().copied().eq(0..written.len() as u32),
            "{stall} ms: a packet is missing before the last one written:\n{}",
            end.log
        );
        let missing = c.sent as usize - written.len();
        let told = told(&end.log);
        assert_eq!(
            missing,
            told,
            "{stall} ms: {} written of {}:\n{}",
            written.len(),
            c.sent,
            end.log
        );
    }
    Ok(())
}

#[test]
fn a_consumer_that_stalls_at_the_stop_loses_nothing_unsaid() -> Result<(), TestError> {
    live(a_stalled_consumer)
}

// ── A file somebody reads along ──────────────────────────────────────────

/// Packets reach the file on a link that then goes silent, and with
/// `--packet-buffered` too; what is there is whole records.
fn a_quiet_link() -> Result<(), TestError> {
    for extra in [&[][..], &["--packet-buffered"], &["--pcapng"]] {
        let mut c = Capture::start("a.pcap", extra)?;
        for n in 1..=3 {
            c.send(1)?;
            c.until("the packet reaches the file", |c| {
                Ok(packets_in(&c.path("a.pcap")) == n)
            })?;
        }
        let end = c.stop(libc::SIGINT)?;
        c.assert_all_once(&["a.pcap"], &end.log)?;
    }
    Ok(())
}

#[test]
fn a_packet_reaches_the_file_without_another_behind_it() -> Result<(), TestError> {
    live(a_quiet_link)
}

/// Standard output is an output like any other.
fn standard_output() -> Result<(), TestError> {
    let mut c = Capture::start("/dev/stdout", &[])?;
    c.send(2_000)?;
    let end = c.stop(libc::SIGINT)?;
    assert!(end.status.success(), "{}:\n{}", end.status, end.log);
    c.assert_all_once(&["stdout"], &end.log)
}

#[test]
fn a_capture_to_standard_output_keeps_every_packet() -> Result<(), TestError> {
    live(standard_output)
}

// ── Rotation ─────────────────────────────────────────────────────────────

/// The names a run rotating `stem.pcap` gives its files, in order.
fn names(files: usize) -> Vec<String> {
    (0..files)
        .map(|n| match n {
            0 => "r.pcap".to_string(),
            n => format!("r_{n:05}.pcap"),
        })
        .collect()
}

/// SIGUSR1 on an idle link: the next file appears with no packet to prompt it,
/// the finished one is whole by then, and a rotation with nothing captured
/// leaves a valid empty file.
fn a_rotation_on_an_idle_link() -> Result<(), TestError> {
    let names = names(4);
    let mut c = Capture::start(&names[0], &[])?;
    for (k, next) in names.iter().enumerate().skip(1) {
        // Nothing is captured before the third rotation.
        if k != 3 {
            c.send(10)?;
            // The signal is not ordered with packets still on their way.
            c.until("the packets reach the file", |c| {
                Ok(packets_in(&c.path(&names[k - 1])) == 10)
            })?;
        }
        c.signal(libc::SIGUSR1)?;
        c.until("the next file appears", |c| Ok(c.path(next).exists()))?;
        let closed = records(&std::fs::read(c.path(&names[k - 1]))?)?;
        assert_eq!(closed.len(), if k == 3 { 0 } else { 10 }, "file {}", k - 1);
    }
    let end = c.stop(libc::SIGINT)?;
    let files: Vec<&str> = names.iter().map(String::as_str).collect();
    c.assert_all_once(&files, &end.log)
}

#[test]
fn a_rotation_does_not_wait_for_a_packet() -> Result<(), TestError> {
    live(a_rotation_on_an_idle_link)
}

/// `--split duration` closes a file on a silent link when its time is up, and
/// makes no empty files while the silence lasts.
fn a_split_by_time() -> Result<(), TestError> {
    let names = names(3);
    let mut c = Capture::start(&names[0], &["--split", "duration:1"])?;
    c.send(10)?;
    c.until("the file is split", |c| Ok(c.path(&names[1]).exists()))?;
    assert_eq!(packets_in(&c.path(&names[0])), 10, "the finished file");
    std::thread::sleep(Duration::from_millis(2_500));
    assert!(!c.path(&names[2]).exists(), "a silent link split again");
    c.send(10)?;
    c.until("the file is split again", |c| {
        Ok(c.path(&names[2]).exists())
    })?;
    let end = c.stop(libc::SIGINT)?;
    c.assert_all_once(&[&names[0], &names[1], &names[2]], &end.log)
}

#[test]
fn a_split_by_time_happens_on_a_silent_link_and_only_with_packets() -> Result<(), TestError> {
    live(a_split_by_time)
}

/// How a script that rotates between its phases drives one run: a burst, then
/// SIGUSR1, only closed files read during the run, every file merged at the
/// end. `workarounds` adds what releases up to 0.5.302 needed: one trigger
/// packet after each signal, and a pause before the stop.
fn phases(workarounds: bool) -> Result<(), TestError> {
    const ROTATIONS: usize = 5;
    let names = names(ROTATIONS + 1);
    let mut c = Capture::start(&names[0], &["--buffer", "16"])?;
    for k in 0..ROTATIONS {
        c.send(1_000)?;
        c.signal(libc::SIGUSR1)?;
        if workarounds {
            c.send(1)?;
        }
        // The next name says that this file is closed.
        c.until("the next file appears", |c| {
            Ok(c.path(&names[k + 1]).exists())
        })?;
        let closed = std::fs::read(c.path(&names[k]))?;
        records(&closed).map_err(|e| format!("closed file {k} is not whole: {e}"))?;
        if workarounds {
            // The trigger comes after the signal, so after the rotation, and
            // is never in the file the signal closed.
            let trigger = c.sent - 1;
            assert!(!numbers(&records(&closed)?).contains(&trigger), "file {k}");
        }
    }
    c.send(1_000)?;
    if workarounds {
        std::thread::sleep(Duration::from_millis(100));
    }
    let end = c.stop(libc::SIGINT)?;
    assert!(end.status.success(), "{}:\n{}", end.status, end.log);
    assert!(end.log.contains("no drops"), "{}", end.log);
    assert!(
        !c.path(&format!("r_{:05}.pcap", ROTATIONS + 1)).exists(),
        "one signal, one file"
    );
    let files: Vec<&str> = names.iter().map(String::as_str).collect();
    c.assert_all_once(&files, &end.log)
}

#[test]
fn a_run_rotated_by_signal_merges_to_every_packet_once() -> Result<(), TestError> {
    live(|| phases(false))
}

#[test]
fn a_run_rotated_with_trigger_packets_merges_to_every_packet_once() -> Result<(), TestError> {
    live(|| phases(true))
}

// ── The output directory and the privilege drop ──────────────────────────

/// Root drops to `nobody` before it creates `-O`, so a directory only root can
/// write is refused at the start, whatever the path and the config, and the
/// refusal names each way out.
fn a_directory_the_drop_user_cannot_write() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let absolute = dir.path().join("x.pcap");
    for path in ["x.pcap", "./x.pcap", absolute.to_str().ok_or("utf-8")?] {
        let out = Command::new(BIN)
            .current_dir(dir.path())
            .args([
                "-N",
                "--no-config",
                "-d",
                "lo",
                "--duration",
                "5",
                "-O",
                path,
            ])
            .env("SIPNAB_LOG", "off")
            .output()?;
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{path}: {said}");
        for way in [
            "user 'nobody'",
            "install -d -o nobody",
            "--user",
            "--no-priv-drop",
        ] {
            assert!(said.contains(way), "{path}: no {way:?} in {said}");
        }
        assert!(!absolute.exists(), "{path}: refused, and yet created");
    }
    Ok(())
}

#[test]
fn an_output_only_root_can_create_is_refused_with_the_ways_out() -> Result<(), TestError> {
    as_root(a_directory_the_drop_user_cannot_write)
}

// ── The TUI ──────────────────────────────────────────────────────────────

#[cfg(feature = "tui")]
mod busy_tui {
    use super::*;
    use std::os::fd::FromRawFd as _;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// One end of a pair of virtual Ethernet devices in a network namespace of its
    /// own, where a packet is seen once, as on a real interface.
    const VETH: Link = ("tail0", "192.0.2.1", "192.0.2.2");

    /// The commands that make [`VETH`]. Nothing answers at the far address, so it
    /// gets a fixed neighbor entry.
    const MAKE_VETH: &str = "ip link add tail0 type veth peer name tail1 && \
     ip addr add 192.0.2.1/24 dev tail0 && ip link set tail1 up && ip link set tail0 up && \
     ip neigh add 192.0.2.2 lladdr 02:00:00:00:00:02 dev tail0 nud permanent";

    /// Set in the run of this binary that has [`VETH`].
    const HAS_VETH: &str = "SIPNAB_TAIL_TEST_HAS_VETH";

    /// Run `body` as root with [`VETH`], in this same test run again.
    fn on_veth(body: fn() -> Result<(), TestError>) -> Result<(), TestError> {
        if std::env::var_os(HAS_VETH).is_some() {
            return body();
        }
        // SAFETY: geteuid has no preconditions.
        let mut command = if unsafe { libc::geteuid() } == 0 {
            Command::new("env")
        } else if test_prereq::present(
            "sudo",
            test_prereq::Need::Optional(root_run::SUDO_REASON),
            root_run::sudo_probe(),
        ) {
            root_run::sudo()?
        } else {
            return Ok(());
        };
        let thread = std::thread::current();
        let name = thread.name().ok_or("a test runs on a named thread")?;
        let status = command
            .args(["env", "SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1"])
            .arg(format!("{HAS_VETH}=1"))
            .args(["unshare", "--net", "sh", "-c"])
            .arg(format!("{MAKE_VETH} && exec \"$@\""))
            .arg("sh")
            .arg(std::env::current_exe()?)
            .args([name, "--exact", "--nocapture"])
            .status()?;
        assert!(status.success(), "{name} failed on a veth: {status}");
        Ok(())
    }

    /// The TUI captures in another ring format than a headless run (TPACKET_V2),
    /// where libpcap can end a read as broken and hand over a packet with it. Fifty
    /// stops with packets coming in all the while: no packet is missing before the
    /// last one written, and none sent before the stop is missing unsaid.
    fn stops_of_a_busy_tui() -> Result<(), TestError> {
        const AT_ONCE: usize = 5;
        const EACH: usize = 10;
        let runs: Vec<_> = (0..AT_ONCE)
            .map(|_| {
                std::thread::spawn(|| -> Result<(), String> {
                    for _ in 0..EACH {
                        stop_a_busy_tui().map_err(|e| e.to_string())?;
                    }
                    Ok(())
                })
            })
            .collect();
        for run in runs {
            run.join().map_err(|_| "a run panicked")??;
        }
        Ok(())
    }

    /// One stop of a TUI under steady traffic.
    fn stop_a_busy_tui() -> Result<(), TestError> {
        let (master, terminal) = open_terminal()?;
        let mut screen = std::fs::File::from(master);
        // Ends when the terminal closes with the run.
        let drawn = std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            while screen.read(&mut bytes).is_ok_and(|n| n > 0) {}
        });
        let mut c = Capture::start_on(VETH, Some(terminal), "a.pcap", &["--buffer", "128"])?;
        let (sent, done) = (AtomicU32::new(0), AtomicBool::new(false));
        let sender = c.sender.try_clone()?;
        let to = c.to;
        let (before, end) = std::thread::scope(|scope| -> Result<_, TestError> {
            scope.spawn(|| {
                let mut n = 0;
                while !done.load(Ordering::Relaxed) {
                    let mut datagram = format!("SEQ{n:08}").into_bytes();
                    datagram.resize(161, b'x');
                    if sender.send_to(&datagram, to).is_ok() {
                        n += 1;
                        sent.store(n, Ordering::Release);
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            });
            std::thread::sleep(Duration::from_millis(300));
            let before = sent.load(Ordering::Acquire);
            let end = c.stop(libc::SIGINT);
            done.store(true, Ordering::Relaxed);
            Ok((before as usize, end?))
        })?;
        drawn.join().map_err(|_| "the screen reader panicked")?;
        let written = numbers(&records(&std::fs::read(c.path("a.pcap"))?)?);
        let last = written.last().map_or(0, |n| *n as usize + 1);
        let holes = last - written.len();
        let dropped = dropped_by_the_kernel(&end.log);
        if holes > dropped {
            return Err(format!(
                "{holes} packets missing before the last one written, {dropped} said:\n{}",
                end.log
            )
            .into());
        }
        let told = told(&end.log);
        if written.len() + told < before {
            return Err(format!(
                "{before} sent before the stop, {} written, {told} said to be missing:\n{}",
                written.len(),
                end.log
            )
            .into());
        }
        Ok(())
    }

    /// A terminal of 80 by 24: the side the test reads, and the side the TUI has.
    fn open_terminal() -> Result<(OwnedFd, OwnedFd), TestError> {
        let (mut master, mut terminal) = (-1, -1);
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: openpty(3) writes the two descriptors, takes no name and no
        // settings, and reads `size`.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        if opened != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        for fd in [master, terminal] {
            // SAFETY: a descriptor openpty just opened. Without the flag a run
            // started beside this one keeps the terminal open.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        // SAFETY: openpty succeeded, so both are open and owned by nothing else.
        Ok(unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(terminal)) })
    }

    #[test]
    fn fifty_stops_of_a_busy_tui_lose_nothing_unsaid() -> Result<(), TestError> {
        on_veth(stops_of_a_busy_tui)
    }
}

include!("support/child_lifetime.rs");
