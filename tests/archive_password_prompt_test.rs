// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The archive password prompt, driven through a pseudo-terminal.
//!
//! Each run gets a fresh session whose controlling terminal is the slave side
//! of a pty this test holds, so `/dev/tty` inside sipnab is that pty. The test
//! reads what sipnab writes to the terminal from the master side and types
//! into it. stdin is always `/dev/null`: the prompt must not depend on it.
//!
//! Every password is minted at runtime, and each one is a sentinel: it must
//! appear in no byte the terminal showed (the prompt echoes nothing) and no
//! byte of stdout or stderr.
#![cfg(all(target_os = "linux", feature = "native", feature = "archive"))]

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[path = "support/pcap_build.rs"]
mod pcap_build;

type TestError = Box<dyn std::error::Error>;

fn mint(label: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    label.hash(&mut h);
    std::process::id().hash(&mut h);
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        .hash(&mut h);
    format!("pw{:016x}{label}", h.finish())
}

fn capture(call_id: &str) -> Result<Vec<u8>, TestError> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("c.pcap");
    let frames: Vec<(Vec<u8>, u64)> = pcap_build::sip_call_frames(call_id, "b1", "alice", "bob")
        .into_iter()
        .enumerate()
        .map(|(i, f)| (f, 10_000_000 + i as u64 * 1_000))
        .collect();
    pcap_build::write_pcap_at(&p, &frames, 1)?;
    Ok(std::fs::read(&p)?)
}

/// An AES-256 ZIP holding one call under `calls/a.pcap`.
fn locked_zip(dir: &Path, call_id: &str, password: &str) -> Result<PathBuf, TestError> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .with_aes_encryption(zip::AesMode::Aes256, password);
    w.start_file("calls/a.pcap", opts)?;
    w.write_all(&capture(call_id)?)?;
    let bytes = w.finish()?.into_inner();
    let path = dir.join("evidence.zip");
    std::fs::write(&path, bytes)?;
    Ok(path)
}

/// A pty pair: the master this test reads and types into, the slave that
/// becomes sipnab's controlling terminal.
struct Pty {
    master: OwnedFd,
    slave: OwnedFd,
}

fn pty() -> Pty {
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty writes two descriptors into the two out-pointers, which
    // point at live locals; the name, termios and winsize pointers are null,
    // which openpty accepts.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: both descriptors were just returned by openpty and are owned by
    // nothing else.
    unsafe {
        Pty {
            master: OwnedFd::from_raw_fd(master),
            slave: OwnedFd::from_raw_fd(slave),
        }
    }
}

/// The slave's local flags, to see whether echo and canonical mode are on.
fn lflag(fd: &OwnedFd) -> libc::tcflag_t {
    // SAFETY: tcgetattr fills a termios the zeroed local provides.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: fd is an open terminal descriptor, and t is a valid termios.
    let rc = unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut t) };
    assert_eq!(rc, 0, "tcgetattr: {}", std::io::Error::last_os_error());
    t.c_lflag
}

/// A sipnab run in its own session, with the pty as its controlling
/// terminal when `with_tty`, and none at all otherwise.
struct Session {
    child: std::process::Child,
    pty: Pty,
    screen: String,
    /// stdout and stderr, drained as they arrive: a trace-level run writes
    /// more than a pipe holds, and an undrained pipe stops it mid-write.
    drains: Vec<std::thread::JoinHandle<Vec<u8>>>,
    /// Cursor-position queries (`ESC [6n`) already answered. A real terminal
    /// answers each one; the TUI's terminal library asks at startup and gives
    /// up after two seconds without an answer. Until this was answered, the
    /// TUI in these tests never started, and the tests passed only because a
    /// TUI that failed to start exited 0 (TTY-EXIT-1).
    answered: usize,
}

/// Read `src` to its end on a thread.
fn drain(mut src: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = src.read_to_end(&mut out);
        out
    })
}

fn start(args: &[&str], tmpdir: &Path, with_tty: bool) -> Result<Session, TestError> {
    start_with(args, tmpdir, with_tty, false)
}

/// [`start`], with stdout on the terminal too when `stdout_tty`, as a TUI run
/// needs.
fn start_with(
    args: &[&str],
    tmpdir: &Path,
    with_tty: bool,
    stdout_tty: bool,
) -> Result<Session, TestError> {
    let pty = pty();
    let slave = pty.slave.as_raw_fd();
    let master = pty.master.as_raw_fd();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sipnab"));
    cmd.args(args)
        .env("TMPDIR", tmpdir)
        .env("SIPNAB_LOG", "trace")
        .env("NO_COLOR", "1")
        .env_remove("SIPNAB_ARCHIVE_PASSWORD")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    if stdout_tty {
        let out = pty.slave.try_clone()?;
        cmd.stdout(Stdio::from(out));
    } else {
        cmd.stdout(Stdio::piped());
    }
    // SAFETY: between fork and exec this calls only async-signal-safe
    // functions (close, setsid, ioctl) on descriptors the child inherited.
    unsafe {
        cmd.pre_exec(move || {
            libc::close(master);
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if with_tty && libc::ioctl(slave, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(slave);
            Ok(())
        });
    }
    let mut child = cmd.tied_to_test().spawn()?;
    let drains = vec![
        match child.stdout.take() {
            Some(out) => drain(out),
            None => drain(std::io::empty()),
        },
        drain(child.stderr.take().ok_or("stderr")?),
    ];
    Ok(Session {
        child,
        pty,
        screen: String::new(),
        drains,
        answered: 0,
    })
}

impl Session {
    /// Read what the terminal shows until `needle` appears, or fail.
    fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !self.screen.contains(needle) {
            assert!(
                Instant::now() < deadline,
                "'{needle}' never appeared on the terminal; it showed:\n{}",
                self.screen
            );
            self.pump(Duration::from_millis(100));
        }
    }

    /// Read whatever the terminal shows within `wait`.
    fn pump(&mut self, wait: Duration) {
        let mut pfd = libc::pollfd {
            fd: self.pty.master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd is one valid pollfd.
        let n = unsafe { libc::poll(&mut pfd, 1, wait.as_millis() as libc::c_int) };
        if n <= 0 {
            return;
        }
        let mut buf = [0u8; 4096];
        // SAFETY: buf is a valid writable buffer of the given length.
        let got = unsafe {
            libc::read(
                self.pty.master.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if got > 0 {
            self.screen
                .push_str(&String::from_utf8_lossy(&buf[..got as usize]));
        }
        // Counted over the whole screen, so a query split across two reads
        // is still answered once.
        let asked = self.screen.matches("\u{1b}[6n").count();
        while self.answered < asked {
            self.type_in(b"\x1b[1;1R");
            self.answered += 1;
        }
    }

    /// Type `bytes` at the terminal.
    fn type_in(&mut self, bytes: &[u8]) {
        // SAFETY: bytes is a valid readable buffer of the given length.
        let n = unsafe {
            libc::write(
                self.pty.master.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
            )
        };
        assert_eq!(n as usize, bytes.len());
    }

    /// Wait for sipnab to exit, reading the terminal meanwhile.
    fn finish(mut self) -> Result<Finished, TestError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(_status) = self.child.try_wait()? {
                break;
            }
            if Instant::now() >= deadline {
                // This test's own unreaped child: kill and reap it, so a
                // failing test leaves no process behind.
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(format!("sipnab hung:\n{}", self.screen).into());
            }
            self.pump(Duration::from_millis(50));
        }
        self.pump(Duration::from_millis(50));
        let lflag = lflag(&self.pty.slave);
        let status = self.child.wait()?;
        let mut drained = Vec::new();
        for h in self.drains {
            drained.push(h.join().map_err(|_| "drain thread panicked")?);
        }
        let mut drained = drained.into_iter();
        let stdout = drained.next().unwrap_or_default();
        let stderr = drained.next().unwrap_or_default();
        Ok(Finished {
            code: status.code(),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            screen: self.screen,
            lflag,
        })
    }
}

struct Finished {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    screen: String,
    lflag: libc::tcflag_t,
}

impl Finished {
    fn assert_sealed(&self, password: &str) {
        for (what, text) in [
            ("the terminal", &self.screen),
            ("stdout", &self.stdout),
            ("stderr", &self.stderr),
        ] {
            assert!(!text.contains(password), "the password appeared on {what}");
        }
    }

    fn assert_terminal_restored(&self) {
        assert!(
            self.lflag & libc::ECHO != 0 && self.lflag & libc::ICANON != 0,
            "echo and line mode were not restored: lflag {:o}",
            self.lflag
        );
    }
}

fn args(spec: &str) -> Vec<String> {
    [
        "-N",
        "-I",
        spec,
        "--json-dialogs",
        "--no-cli-print",
        "--portrange",
        "1-65535",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

#[test]
fn the_prompt_asks_on_the_terminal_with_stdin_redirected_and_echoes_nothing()
-> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("prompt");
    let zip = locked_zip(root.path(), "prompt@test", &password)?;
    let spec = zip.display().to_string();
    let a = args(&spec);
    let mut s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        true,
    )?;
    s.wait_for("(member calls/a.pcap, attempt 1 of 3): ");
    assert!(
        s.screen.contains(&format!("Password for {spec}")),
        "{}",
        s.screen
    );
    s.type_in(password.as_bytes());
    s.type_in(b"\r");
    let done = s.finish()?;
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    assert!(done.stdout.contains("prompt@test"), "{}", done.stderr);
    done.assert_sealed(&password);
    done.assert_terminal_restored();
    Ok(())
}

#[test]
fn three_wrong_attempts_skip_the_member() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("three");
    let zip = locked_zip(root.path(), "three@test", &password)?;
    let a = args(&zip.display().to_string());
    let mut s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        true,
    )?;
    let wrong: Vec<String> = (0..3).map(|i| mint(&format!("wrong{i}"))).collect();
    for (i, w) in wrong.iter().enumerate() {
        s.wait_for(&format!("attempt {} of 3): ", i + 1));
        s.type_in(w.as_bytes());
        s.type_in(b"\r");
    }
    let done = s.finish()?;
    assert_eq!(done.code, Some(1), "{}", done.stderr);
    assert!(
        done.stderr.contains("encrypted_wrong_password"),
        "{}",
        done.stderr
    );
    assert_eq!(
        done.screen.matches("Wrong password.").count(),
        2,
        "{}",
        done.screen
    );
    assert!(!done.screen.contains("attempt 4"), "{}", done.screen);
    for w in &wrong {
        done.assert_sealed(w);
    }
    done.assert_sealed(&password);
    done.assert_terminal_restored();
    Ok(())
}

#[test]
fn an_empty_entry_skips_the_archive() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("empty");
    let zip = locked_zip(root.path(), "empty@test", &password)?;
    let a = args(&zip.display().to_string());
    let mut s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        true,
    )?;
    s.wait_for("attempt 1 of 3): ");
    s.type_in(b"\r");
    let done = s.finish()?;
    assert_eq!(done.code, Some(1), "{}", done.stderr);
    assert!(
        done.stderr.contains("encrypted_no_password"),
        "{}",
        done.stderr
    );
    assert!(!done.screen.contains("attempt 2"), "{}", done.screen);
    done.assert_terminal_restored();
    Ok(())
}

impl Session {
    /// Send `signal` to sipnab, by the pid recorded at spawn, once it is
    /// confirmed to be this unreaped child running the sipnab binary.
    fn signal(&mut self, signal: libc::c_int) -> Result<(), TestError> {
        if self.child.try_wait()?.is_some() {
            return Err("sipnab already exited".into());
        }
        let pid = libc::pid_t::try_from(self.child.id())?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        if exe != std::fs::canonicalize(env!("CARGO_BIN_EXE_sipnab"))? {
            return Err(format!("pid {pid} runs {}, not sipnab", exe.display()).into());
        }
        // SAFETY: kill(2) on this session's own unreaped child.
        if unsafe { libc::kill(pid, signal) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

/// Send `signal` to a run waiting at the prompt, and return how it ended.
fn signal_at_the_prompt(signal: libc::c_int, label: &str) -> Result<Finished, TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint(label);
    let zip = locked_zip(root.path(), &format!("{label}@test"), &password)?;
    let a = args(&zip.display().to_string());
    let mut s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        true,
    )?;
    s.wait_for("attempt 1 of 3): ");
    s.type_in(b"half");
    s.signal(signal)?;
    let done = s.finish()?;
    assert!(
        !done.stdout.contains(&format!("{label}@test")),
        "a run stopped at the prompt reported the locked call: {}",
        done.stdout
    );
    done.assert_terminal_restored();
    Ok(done)
}

/// SIGTERM at the prompt stops the run as SIGTERM stops any run: the
/// terminal restored, nothing read, exit 0. Until 0.5.235 it exited 130,
/// the status of Ctrl-C typed at the prompt.
#[test]
fn sigterm_at_the_prompt_stops_with_0() -> Result<(), TestError> {
    let done = signal_at_the_prompt(libc::SIGTERM, "sigterm")?;
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    Ok(())
}

/// SIGINT sent to the process is a stop as well, and not the Ctrl-C typed at
/// the prompt, which exits 130.
#[test]
fn sigint_at_the_prompt_stops_with_0() -> Result<(), TestError> {
    let done = signal_at_the_prompt(libc::SIGINT, "sigint")?;
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    Ok(())
}

/// SIGHUP at the prompt stops the run and exits 129, as every run SIGHUP
/// stops does.
#[test]
fn sighup_at_the_prompt_stops_with_129() -> Result<(), TestError> {
    let done = signal_at_the_prompt(libc::SIGHUP, "sighup")?;
    assert_eq!(done.code, Some(129), "{}", done.stderr);
    Ok(())
}

#[test]
fn ctrl_c_at_the_prompt_restores_the_terminal_and_stops() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("ctrlc");
    let zip = locked_zip(root.path(), "ctrlc@test", &password)?;
    let a = args(&zip.display().to_string());
    let mut s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        true,
    )?;
    s.wait_for("attempt 1 of 3): ");
    s.type_in(b"half");
    s.type_in(&[0x03]);
    let done = s.finish()?;
    // 130, the documented status of Ctrl-C typed at the prompt; a stop
    // signal there is a stop like any other (0, or 129 after SIGHUP).
    assert_eq!(done.code, Some(130), "{}", done.stderr);
    assert!(!done.stdout.contains("ctrlc@test"));
    done.assert_terminal_restored();
    Ok(())
}

#[test]
fn no_password_prompt_never_asks_even_with_a_terminal() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("noprompt");
    let zip = locked_zip(root.path(), "noprompt@test", &password)?;
    let mut a = args(&zip.display().to_string());
    a.push("--no-password-prompt".into());
    let s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        true,
    )?;
    let done = s.finish()?;
    assert_eq!(done.code, Some(1), "{}", done.stderr);
    assert!(!done.screen.contains("Password for"), "{}", done.screen);
    assert!(
        done.stderr.contains("encrypted_no_password"),
        "{}",
        done.stderr
    );
    Ok(())
}

#[test]
fn without_a_terminal_there_is_no_prompt_and_no_hang() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("notty");
    let zip = locked_zip(root.path(), "notty@test", &password)?;
    let a = args(&zip.display().to_string());
    let started = Instant::now();
    let s = start(
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        tmp.path(),
        false,
    )?;
    let done = s.finish()?;
    assert_eq!(done.code, Some(1), "{}", done.stderr);
    assert!(!done.screen.contains("Password for"), "{}", done.screen);
    assert!(
        done.stderr.contains("encrypted_no_password"),
        "{}",
        done.stderr
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    Ok(())
}

#[test]
fn a_decrypted_export_warns_that_it_is_written_unencrypted() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("export");
    let zip = locked_zip(root.path(), "export@test", &password)?;
    let pw_file = root.path().join("pw");
    std::fs::write(&pw_file, format!("{password}\n"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pw_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let out = root.path().join("out.pcap");
    let s = start(
        &[
            "-N",
            "-I",
            &zip.display().to_string(),
            "--archive-password-file",
            &pw_file.display().to_string(),
            "-O",
            &out.display().to_string(),
            "--no-cli-print",
        ],
        tmp.path(),
        false,
    )?;
    let done = s.finish()?;
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    assert_eq!(
        done.stderr
            .matches("decrypted from a password-protected archive")
            .count(),
        1,
        "{}",
        done.stderr
    );
    done.assert_sealed(&password);
    Ok(())
}

/// `-I` in TUI mode resolves before the TUI takes the screen, so the prompt
/// asks on the plain terminal first; the TUI then opens on what it read.
#[test]
fn the_tui_asks_for_an_i_archive_before_it_draws() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let tmp = tempfile::tempdir()?;
    let password = mint("tuistart");
    let zip = locked_zip(root.path(), "tuistart@test", &password)?;
    let spec = zip.display().to_string();
    let mut s = start_with(&["-I", &spec], tmp.path(), true, true)?;
    s.wait_for("attempt 1 of 3): ");
    assert!(
        !s.screen.contains("\u{1b}[?1049h"),
        "the prompt came before the TUI's alternate screen"
    );
    s.type_in(password.as_bytes());
    s.type_in(b"\r");
    // The TUI takes the screen, then quits on `q` and its confirmation.
    s.wait_for("\u{1b}[?1049h");
    std::thread::sleep(Duration::from_millis(500));
    s.type_in(b"q");
    std::thread::sleep(Duration::from_millis(300));
    s.type_in(b"y");
    let done = s.finish()?;
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    done.assert_sealed(&password);
    done.assert_terminal_restored();
    Ok(())
}

include!("support/child_lifetime.rs");
