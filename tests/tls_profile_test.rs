// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

#![cfg(unix)]
//! `--tls-profile` and `[tls] profile` through the real binary.
//!
//! `src/tls_files/cnsa2_tests.rs` and `src/tls_files/approved_tests.rs` test
//! the profiles' algorithms in memory.
//! This file tests the wiring the unit tests cannot see: that `main`, `sipnab
//! fleet serve` and the HEP sender install the profile before they build an
//! endpoint, that the flag and the configuration key reach it, that the flag
//! overrides the key, and that a refusal reaches the operator with the
//! requirement named.
//!
//! Counts: success 6, failure 18, edge 3.

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
#[path = "support/tls_pki.rs"]
mod tls_pki;

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
use std::io::{BufRead as _, BufReader};
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
use std::time::{Duration, Instant};

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
use tls_pki::TestError;

/// The start of every profile refusal sipnab writes.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
const PROFILE: &str = "the CNSA 2.0 TLS profile (cnsa2)";

/// A running sipnab whose stderr lines are collected; killed on drop.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
struct Running {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    seen: Vec<String>,
}

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
impl Running {
    /// Start `sipnab args...`.
    fn spawn(args: &[&str]) -> Result<Running, TestError> {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(args)
            .env("SIPNAB_LOG", "debug")
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .tied_to_test()
            .spawn()?;
        // Both streams, line by line: a report (stdout) and the log
        // (stderr) are read the same way.
        let err = child.stderr.take().ok_or("stderr is piped")?;
        let out = child.stdout.take().ok_or("stdout is piped")?;
        let (tx, lines) = std::sync::mpsc::channel();
        let tx_out = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx_out.send(line);
            }
        });
        Ok(Running {
            child,
            lines,
            seen: Vec::new(),
        })
    }

    /// The first line holding `marker`, waiting up to `within`.
    fn line_with(&mut self, marker: &str, within: Duration) -> Result<String, TestError> {
        let by = Instant::now() + within;
        if let Some(l) = self.seen.iter().find(|l| l.contains(marker)) {
            return Ok(l.clone());
        }
        loop {
            let left = by.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if line.contains(marker) {
                        return Ok(line);
                    }
                }
                Err(_) => {
                    return Err(format!(
                        "no line with {marker:?} within {within:?}; stderr so far:\n{}",
                        self.seen.join("\n")
                    )
                    .into());
                }
            }
        }
    }

    /// `127.0.0.1:<port>` from the line holding `marker`, whose last word
    /// ends with the port.
    fn addr_after(&mut self, marker: &str) -> Result<String, TestError> {
        let line = self.line_with(marker, test_timeout(15))?;
        let rest = line.split(marker).nth(1).ok_or("marker")?;
        let word = rest.split_whitespace().next().ok_or("an address")?;
        let port = word
            .trim_end_matches(|c: char| !c.is_ascii_digit())
            .rsplit(':')
            .next()
            .ok_or("a port")?;
        Ok(format!("127.0.0.1:{}", port.parse::<u16>()?))
    }
}

/// Run `sipnab args...` until it exits or `wait` passes: `(stderr, code)`.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
fn run_until_exit(args: &[&str], wait: Duration) -> Result<(String, Option<i32>), TestError> {
    let mut run = Running::spawn(args)?;
    let by = Instant::now() + wait;
    let code = loop {
        if let Ok(Some(status)) = run.child.try_wait() {
            break status.code();
        }
        if Instant::now() >= by {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // A run still going is stopped, so its pipes close and the readers end.
    if code.is_none() {
        let _ = run.child.kill();
        let _ = run.child.wait();
    }
    let rest = drain_closed(&run.lines, test_timeout(10));
    run.seen.extend(rest);
    Ok((run.seen.join("\n"), code))
}

/// Assert `args` stops sipnab at startup with a failure status, naming every
/// one of `needles`, and never reports `listening`.
#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
fn assert_start_refused(args: &[&str], needles: &[&str], listening: &str) -> Result<(), TestError> {
    let (stderr, code) = run_until_exit(args, test_timeout(15))?;
    assert!(
        matches!(code, Some(c) if c != 0),
        "{args:?} must stop with a failure status, got {code:?}:\n{stderr}"
    );
    for needle in needles {
        assert!(
            stderr.contains(needle),
            "{args:?} must name {needle:?}:\n{stderr}"
        );
    }
    assert!(
        !stderr.contains(listening),
        "{args:?} must not serve:\n{stderr}"
    );
    Ok(())
}

/// A configuration file in `dir` holding `text` (the HEP tests read the
/// `[tls] profile` key through one).
#[cfg(feature = "hep")]
fn config_file(dir: &std::path::Path, text: &str) -> Result<String, TestError> {
    let path = dir.join("sipnab.toml");
    std::fs::write(&path, text)?;
    Ok(path.to_string_lossy().into_owned())
}

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
include!("support/timeout.rs");

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
include!("support/drain.rs");

/// What a [`collector`] saw: the agreed group and the bytes it read, or
/// the handshake error.
#[cfg(any(feature = "hep", feature = "api"))]
type Seen = Result<(Option<rustls::NamedGroup>, usize), String>;

/// A one-connection TLS server on `provider` and `pki`, standing in for a
/// peer sipnab connects to: its address, and what it saw.
#[cfg(any(feature = "hep", feature = "api"))]
fn collector(
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
    pki: &tls_pki::TestPki,
) -> Result<(String, std::sync::mpsc::Receiver<Seen>), TestError> {
    use rustls::pki_types::pem::PemObject as _;
    use std::io::Read as _;
    let chain = rustls::pki_types::CertificateDer::pem_file_iter(&pki.cert)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&pki.key)?;
    let config = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(rustls::ALL_VERSIONS)?
            .with_no_client_auth()
            .with_single_cert(chain, key)?,
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let seen = (|| -> Seen {
            let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
            sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
            let mut conn = rustls::ServerConnection::new(config).map_err(|e| e.to_string())?;
            while conn.is_handshaking() {
                conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
            }
            let group = conn.negotiated_key_exchange_group().map(|g| g.name());
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).unwrap_or(0);
            Ok((group, n))
        })();
        let _ = tx.send(seen);
    });
    Ok((addr, rx))
}

/// The HEP-over-TLS listener.
#[cfg(feature = "hep")]
mod hep_listener {
    use super::tls_pki::{self, TestPki};
    use super::{PROFILE, Running, TestError, assert_start_refused, config_file, test_timeout};

    const STARTED: &str = "HEP listener started on ";

    /// `sipnab -N` with a TLS HEP listener on `pki`, plus `extra`.
    fn listener(pki: &TestPki, extra: &[&str]) -> Result<(Running, String), TestError> {
        let mut args = vec![
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--hep-listen-transport",
            "tls",
            "--hep-tls-cert",
            &pki.cert,
            "--hep-tls-key",
            &pki.key,
            "--duration",
            "60",
            "--quiet",
        ];
        args.extend_from_slice(extra);
        let mut run = Running::spawn(&args)?;
        let addr = run.addr_after(STARTED)?;
        Ok((run, addr))
    }

    /// S1. A cnsa2 listener on an ML-DSA-87 chain agrees ML-KEM-1024,
    /// TLS_AES_256_GCM_SHA384 and TLS 1.3 with a CNSA 2.0 peer.
    #[test]
    fn s_a_cnsa2_listener_agrees_the_profile() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("hep-cnsa2")?;
        let (_run, addr) = listener(&pki, &["--tls-profile", "cnsa2"])?;
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::cnsa2_provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::MLKEM1024),
            "{agreed:?}"
        );
        assert_eq!(
            agreed.suite,
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
            "{agreed:?}"
        );
        assert_eq!(
            agreed.version,
            Some(rustls::ProtocolVersion::TLSv1_3),
            "cnsa2 allows TLS 1.3 only: {agreed:?}"
        );
        Ok(())
    }

    /// S2. Without the flag the listener is `hybrid`, as before: a current
    /// rustls client agrees X25519MLKEM768 on an ECDSA chain.
    #[test]
    fn s_the_default_listener_is_unchanged() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-hybrid")?;
        let (_run, addr) = listener(&pki, &[])?;
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{agreed:?}"
        );
        Ok(())
    }

    /// S6. The default listener serves a client with X25519 alone and names
    /// it in the log, because the coming default will refuse it.
    #[test]
    fn s_the_default_listener_names_a_client_with_x25519_alone() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-x25519")?;
        let (mut run, addr) = listener(&pki, &[])?;
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::x25519_provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(agreed.group, Some(rustls::NamedGroup::X25519), "{agreed:?}");
        let line = run.line_with("--tls-profile approved", test_timeout(10))?;
        assert!(
            line.contains("WARN")
                && line.contains("127.0.0.1")
                && line.contains("inbound")
                && line.contains("X25519"),
            "{line}"
        );
        Ok(())
    }

    /// F18. With `[tls] allow_classical_tls = false` or `--no-classical-tls` a
    /// listener refuses a client with classical groups alone, its log says
    /// what it requires, and it serves a client with X25519MLKEM768.
    /// `--allow-classical-tls` overrides the key.
    #[test]
    fn f_a_listener_without_classical_tls_refuses_and_says_why() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-no-classical")?;
        let cfg = config_file(pki.dir.path(), "[tls]\nallow_classical_tls = false\n")?;
        let connect = |addr: &str, provider| {
            tls_pki::handshake_only(addr, provider, &pki.ca, test_timeout(10))
        };
        for extra in [&["--config", cfg.as_str()][..], &["--no-classical-tls"]] {
            let (mut run, addr) = listener(&pki, extra)?;
            let refused = connect(&addr, tls_pki::classical_provider());
            assert!(refused.is_err(), "{extra:?}: classical: {refused:?}");
            run.line_with(
                "--no-classical-tls ([tls] allow_classical_tls = false) requires TLS 1.3",
                test_timeout(10),
            )?;
            let agreed = connect(&addr, tls_pki::provider())?;
            assert_eq!(
                agreed.group,
                Some(rustls::NamedGroup::X25519MLKEM768),
                "{extra:?}: {agreed:?}"
            );
        }
        let (_run, addr) = listener(&pki, &["--config", &cfg, "--allow-classical-tls"])?;
        let agreed = connect(&addr, tls_pki::classical_provider())?;
        assert!(
            agreed
                .group
                .is_some_and(|g| g != rustls::NamedGroup::X25519MLKEM768),
            "the flag overrides the key: {agreed:?}"
        );
        Ok(())
    }

    /// F17. An approved listener refuses that client, its log says what it
    /// needs, and it serves a client that has secp256r1 as well.
    #[test]
    fn f_an_approved_listener_refuses_x25519_alone_and_says_why() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-approved")?;
        let cfg = config_file(pki.dir.path(), "[tls]\nprofile = \"approved\"\n")?;
        let (mut run, addr) = listener(&pki, &["--config", &cfg])?;
        let refused =
            tls_pki::handshake_only(&addr, tls_pki::x25519_provider(), &pki.ca, test_timeout(10));
        assert!(refused.is_err(), "X25519 alone is refused: {refused:?}");
        run.line_with(
            "--tls-profile approved requires the key-exchange group",
            test_timeout(10),
        )?;
        let agreed = tls_pki::handshake_only(
            &addr,
            tls_pki::classical_provider(),
            &pki.ca,
            test_timeout(10),
        )?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::secp256r1),
            "{agreed:?}"
        );
        Ok(())
    }

    /// F1. A cnsa2 listener refuses a client offering X25519MLKEM768 and
    /// the classical groups (a default rustls client), and its log names
    /// the ML-KEM-1024 requirement.
    #[test]
    fn f_a_hybrid_client_is_refused_and_the_log_says_why() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("hep-cnsa2-hybrid")?;
        let (mut run, addr) = listener(&pki, &["--tls-profile", "cnsa2"])?;
        let refused =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10));
        assert!(
            refused.is_err(),
            "a hybrid client must be refused: {refused:?}"
        );
        let line = run.line_with("allows only ML-KEM-1024", test_timeout(10))?;
        assert!(line.contains(PROFILE), "{line}");
        Ok(())
    }

    /// F2. A cnsa2 listener refuses a client with classical groups only.
    #[test]
    fn f_a_classical_client_is_refused() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("hep-cnsa2-classical")?;
        let (_run, addr) = listener(&pki, &["--tls-profile", "cnsa2"])?;
        let refused = tls_pki::handshake_only(
            &addr,
            tls_pki::classical_provider(),
            &pki.ca,
            test_timeout(10),
        );
        assert!(
            refused.is_err(),
            "a classical client must be refused: {refused:?}"
        );
        Ok(())
    }

    /// F3. `--tls-profile cnsa2` with an ECDSA certificate stops sipnab at
    /// startup, naming the requirement and the file.
    #[test]
    fn f_the_flag_refuses_an_ecdsa_certificate_at_start() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-cnsa2-ecdsa")?;
        assert_start_refused(
            &[
                "-N",
                "--hep-listen",
                "127.0.0.1:0",
                "--hep-listen-transport",
                "tls",
                "--hep-tls-cert",
                &pki.cert,
                "--hep-tls-key",
                &pki.key,
                "--tls-profile",
                "cnsa2",
            ],
            &[
                PROFILE,
                "needs an ML-DSA-87 certificate",
                "ECDSA P-256",
                &pki.cert,
            ],
            STARTED,
        )
    }

    /// F4. `[tls] profile = "cnsa2"` in the configuration file does the same.
    #[test]
    fn f_the_config_key_refuses_an_ecdsa_certificate_at_start() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-cnsa2-config")?;
        let cfg = config_file(pki.dir.path(), "[tls]\nprofile = \"cnsa2\"\n")?;
        assert_start_refused(
            &[
                "-N",
                "--config",
                &cfg,
                "--hep-listen",
                "127.0.0.1:0",
                "--hep-listen-transport",
                "tls",
                "--hep-tls-cert",
                &pki.cert,
                "--hep-tls-key",
                &pki.key,
            ],
            &[PROFILE, "needs an ML-DSA-87 certificate"],
            STARTED,
        )
    }

    /// E1. `--tls-profile hybrid` overrides `[tls] profile = "cnsa2"`: the
    /// ECDSA listener starts.
    #[test]
    fn e_the_flag_overrides_the_config_key() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-override")?;
        let cfg = config_file(pki.dir.path(), "[tls]\nprofile = \"cnsa2\"\n")?;
        let (_run, addr) = listener(&pki, &["--config", &cfg, "--tls-profile", "hybrid"])?;
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::X25519MLKEM768),
            "{agreed:?}"
        );
        Ok(())
    }

    /// E2. `[tls] profile = "cnsa2"` with an ML-DSA-87 chain serves the
    /// profile: the key reaches the listener, not only the refusal.
    #[test]
    fn e_the_config_key_serves_the_profile() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("hep-config-cnsa2")?;
        let cfg = config_file(pki.dir.path(), "[tls]\nprofile = \"cnsa2\"\n")?;
        let (_run, addr) = listener(&pki, &["--config", &cfg])?;
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::cnsa2_provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::MLKEM1024),
            "{agreed:?}"
        );
        let refused =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10));
        assert!(refused.is_err(), "a hybrid client is refused: {refused:?}");
        Ok(())
    }

    /// E3. An unknown profile in the configuration file stops sipnab, naming
    /// the value.
    #[test]
    fn e_an_unknown_config_value_is_refused() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("hep-unknown")?;
        let cfg = config_file(pki.dir.path(), "[tls]\nprofile = \"cnsa3\"\n")?;
        assert_start_refused(
            &["-N", "--config", &cfg, "--hep-listen", "127.0.0.1:0"],
            &["cnsa3"],
            STARTED,
        )
    }
}

/// The HEP sender, a TLS client.
#[cfg(feature = "hep")]
mod hep_sender {
    use super::tls_pki::{self, TestPki};
    use super::{PROFILE, TestError, collector, run_until_exit, test_timeout};

    /// `sipnab` sending the sample call as HEP over TLS to `addr` under
    /// cnsa2, trusting `pki`'s CA: its stderr.
    fn send(addr: &str, pki: &TestPki) -> Result<String, TestError> {
        let (stderr, code) = run_until_exit(
            &[
                "-N",
                "-I",
                "tests/fixtures/sip_call.pcap",
                "--hep-send",
                addr,
                "--hep-send-transport",
                "tls",
                "--hep-tls-ca",
                &pki.ca_file,
                "--hep-send-timeout",
                "3",
                "--tls-profile",
                "cnsa2",
                "--no-cli-print",
            ],
            test_timeout(60),
        )?;
        assert!(code.is_some(), "the run must end:\n{stderr}");
        Ok(stderr)
    }

    /// S3. The sender under cnsa2 agrees ML-KEM-1024 with a CNSA 2.0
    /// collector and sends HEP.
    #[test]
    fn s_the_sender_agrees_the_profile_and_sends() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("sender-cnsa2")?;
        let (addr, seen) = collector(tls_pki::cnsa2_provider(), &pki)?;
        let stderr = send(&addr, &pki)?;
        let (group, bytes) = seen.recv_timeout(test_timeout(30))??;
        assert_eq!(group, Some(rustls::NamedGroup::MLKEM1024), "{stderr}");
        assert!(bytes > 0, "the collector read HEP: {stderr}");
        Ok(())
    }

    /// F5. A collector with the default rustls groups (no ML-KEM-1024) is
    /// refused, and sipnab's error names the profile.
    #[test]
    fn f_the_sender_refuses_a_hybrid_collector_and_says_why() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("sender-hybrid")?;
        let (addr, seen) = collector(tls_pki::provider(), &pki)?;
        let stderr = send(&addr, &pki)?;
        let collector_saw = seen.recv_timeout(test_timeout(30))?;
        assert!(collector_saw.is_err(), "no handshake: {collector_saw:?}");
        assert!(
            stderr.contains(PROFILE),
            "the error names the profile:\n{stderr}"
        );
        Ok(())
    }

    /// F6. A CNSA 2.0 collector with an ECDSA certificate gets no
    /// handshake: the sender offers ML-DSA-87 alone in signature_algorithms,
    /// so the collector has no scheme for its key and refuses, and sipnab
    /// reports the refusal under the profile.
    #[test]
    fn f_the_sender_and_an_ecdsa_collector_do_not_agree() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("sender-ecdsa")?;
        let (addr, seen) = collector(tls_pki::cnsa2_provider(), &pki)?;
        let stderr = send(&addr, &pki)?;
        let collector_saw = seen.recv_timeout(test_timeout(30))?;
        let Err(why) = collector_saw else {
            return Err(format!("the collector must refuse: {collector_saw:?}").into());
        };
        assert!(
            why.contains("NoSignatureSchemesInCommon"),
            "the collector found no scheme for its ECDSA key: {why}"
        );
        assert!(
            stderr.contains("the peer refused the handshake") && stderr.contains(PROFILE),
            "sipnab names the profile:\n{stderr}"
        );
        Ok(())
    }
}

/// The REST API and the metrics endpoint refuse a non-ML-DSA-87 certificate.
#[cfg(any(feature = "api", feature = "metrics"))]
mod http_listeners {
    use super::tls_pki;
    use super::{PROFILE, TestError, assert_start_refused};

    /// F11. A cnsa2 REST API refuses a hybrid client, and its log names
    /// the ML-KEM-1024 requirement (the listener the API and MCP over HTTP
    /// share; the metrics endpoint has its own, F13).
    #[cfg(feature = "api")]
    #[test]
    fn f_the_api_refuses_a_hybrid_client_and_the_log_says_why() -> Result<(), TestError> {
        use super::{Running, test_timeout};
        let pki = tls_pki::mldsa87_pki("api-cnsa2-hybrid")?;
        let mut run = Running::spawn(&[
            "-N",
            "-I",
            "tests/fixtures/sip_call.pcap",
            "--api",
            "127.0.0.1:0",
            "--api-plain-http",
            "--api-tls-cert",
            &pki.cert,
            "--api-tls-key",
            &pki.key,
            "--tls-profile",
            "cnsa2",
        ])?;
        let addr = run.addr_after("REST API listening on ")?;
        assert!(
            run.seen.iter().any(|l| l
                .contains("REST API serves HTTPS only (TLS 1.3, CNSA 2.0 profile, ALPN http/1.1)")),
            "the startup line names TLS 1.3 alone: {:?}",
            run.seen
        );
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::cnsa2_provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::MLKEM1024),
            "{agreed:?}"
        );
        let refused =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10));
        assert!(refused.is_err(), "a hybrid client is refused: {refused:?}");
        let line = run.line_with("allows only ML-KEM-1024", test_timeout(10))?;
        assert!(line.contains(PROFILE), "{line}");
        Ok(())
    }

    /// F7. The REST API under cnsa2 with an ECDSA certificate does not start.
    #[cfg(feature = "api")]
    #[test]
    fn f_the_api_refuses_an_ecdsa_certificate_at_start() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("api-cnsa2")?;
        assert_start_refused(
            &[
                "-N",
                "-I",
                "tests/fixtures/sip_call.pcap",
                "--api",
                "127.0.0.1:0",
                "--api-plain-http",
                "--api-tls-cert",
                &pki.cert,
                "--api-tls-key",
                &pki.key,
                "--tls-profile",
                "cnsa2",
                "--quiet",
            ],
            &[PROFILE, "needs an ML-DSA-87 certificate"],
            "REST API listening on",
        )
    }

    /// F13. A cnsa2 metrics endpoint agrees the profile with a cnsa2
    /// client, refuses a hybrid client, and its log names the ML-KEM-1024
    /// requirement.
    #[cfg(feature = "metrics")]
    #[test]
    fn f_the_metrics_endpoint_refuses_a_hybrid_client_and_the_log_says_why() -> Result<(), TestError>
    {
        use super::{Running, test_timeout};
        let pki = tls_pki::mldsa87_pki("metrics-cnsa2-hybrid")?;
        let mut run = Running::spawn(&[
            "-N",
            "--hep-listen",
            "127.0.0.1:0",
            "--metrics",
            "127.0.0.1:0",
            "--metrics-plain-http",
            "--metrics-tls-cert",
            &pki.cert,
            "--metrics-tls-key",
            &pki.key,
            "--tls-profile",
            "cnsa2",
        ])?;
        let addr = run.addr_after("Prometheus metrics server listening on ")?;
        assert!(
            run.seen.iter().any(|l| l.contains(
                "Prometheus metrics server serves HTTPS only (TLS 1.3, CNSA 2.0 profile)"
            )),
            "the startup line names TLS 1.3 alone: {:?}",
            run.seen
        );
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::cnsa2_provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::MLKEM1024),
            "a cnsa2 client agrees ML-KEM-1024: {agreed:?}"
        );
        let refused =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10));
        assert!(refused.is_err(), "a hybrid client is refused: {refused:?}");
        let line = run.line_with("allows only ML-KEM-1024", test_timeout(10))?;
        assert!(line.contains(PROFILE), "the log names the profile: {line}");
        Ok(())
    }

    /// F8. The metrics endpoint under cnsa2 with an ECDSA certificate does
    /// not start.
    #[cfg(feature = "metrics")]
    #[test]
    fn f_the_metrics_endpoint_refuses_an_ecdsa_certificate_at_start() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("metrics-cnsa2")?;
        assert_start_refused(
            &[
                "-N",
                "--hep-listen",
                "127.0.0.1:0",
                "--metrics",
                "127.0.0.1:0",
                "--metrics-plain-http",
                "--metrics-tls-cert",
                &pki.cert,
                "--metrics-tls-key",
                &pki.key,
                "--tls-profile",
                "cnsa2",
                "--quiet",
            ],
            &[PROFILE, "needs an ML-DSA-87 certificate"],
            "Prometheus metrics server listening on",
        )
    }
}

/// `sipnab fleet serve`, which reads no configuration file. (Not named
/// `fleet_center`: that is a support file this binary does not include.)
#[cfg(feature = "api")]
mod fleet_serve {
    use super::tls_pki::{self, TestPki};
    use super::{PROFILE, Running, TestError, assert_start_refused, test_timeout};

    /// The arguments of a TLS center on `pki` in `pki.dir`.
    fn args(pki: &TestPki) -> Result<Vec<String>, TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = pki.dir.path();
        let signing = dir.join("center.signing");
        std::fs::write(
            &signing,
            "fleet-center-cnsa2-signing-key-0123456789abcdef\n",
        )?;
        let store_key = dir.join("center.storekey");
        std::fs::write(&store_key, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n")?;
        for f in [&signing, &store_key] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok([
            "fleet",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--plain-http",
            "--store",
            &dir.join("center.store").to_string_lossy(),
            "--store-key-file",
            &store_key.to_string_lossy(),
            "--signing-key-file",
            &signing.to_string_lossy(),
            "--tls-cert",
            &pki.cert,
            "--tls-key",
            &pki.key,
            "--tls-profile",
            "cnsa2",
        ]
        .map(String::from)
        .to_vec())
    }

    /// The center's log line once it serves.
    const SERVING: &str = "fleet center serving";

    /// The address the center serves on, from its `fleet center serving
    /// ... on <addr>` line.
    fn serving_addr(run: &mut Running) -> Result<String, TestError> {
        let line = run.line_with(SERVING, test_timeout(15))?;
        let addr = line.rsplit(" on ").next().ok_or("an address")?.trim();
        let port = addr.rsplit(':').next().ok_or("a port")?;
        Ok(format!("127.0.0.1:{}", port.parse::<u16>()?))
    }

    /// F9. `fleet serve --tls-profile cnsa2` with an ECDSA certificate does
    /// not start.
    #[test]
    fn f_the_center_refuses_an_ecdsa_certificate_at_start() -> Result<(), TestError> {
        let pki = tls_pki::test_pki("fleet-cnsa2-ecdsa")?;
        let args = args(&pki)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_start_refused(&refs, &[PROFILE, "needs an ML-DSA-87 certificate"], SERVING)
    }

    /// S4. `fleet serve --tls-profile cnsa2` on an ML-DSA-87 chain agrees the
    /// profile with a CNSA 2.0 peer.
    #[test]
    fn s_the_center_agrees_the_profile() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("fleet-cnsa2")?;
        let args = args(&pki)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut run = Running::spawn(&refs)?;
        let addr = serving_addr(&mut run)?;
        let agreed =
            tls_pki::handshake_only(&addr, tls_pki::cnsa2_provider(), &pki.ca, test_timeout(10))?;
        assert_eq!(
            agreed.group,
            Some(rustls::NamedGroup::MLKEM1024),
            "{agreed:?}"
        );
        Ok(())
    }

    /// F10. The same center refuses a default (hybrid) rustls client: the
    /// flag reached the center, which reads no configuration file.
    #[test]
    fn f_the_center_refuses_a_hybrid_client() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("fleet-cnsa2-hybrid")?;
        let args = args(&pki)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut run = Running::spawn(&refs)?;
        let addr = serving_addr(&mut run)?;
        let refused =
            tls_pki::handshake_only(&addr, tls_pki::provider(), &pki.ca, test_timeout(10));
        assert!(refused.is_err(), "a hybrid client is refused: {refused:?}");
        Ok(())
    }
}

/// `sipnab fleet inventory`, an HTTPS client that reads no configuration
/// file.
#[cfg(feature = "api")]
mod fleet_inventory {
    use super::tls_pki::{self, TestPki};
    use super::{PROFILE, TestError, collector, run_until_exit, test_timeout};

    /// Ask the one instance at `addr` for its inventory under cnsa2,
    /// trusting `pki`'s CA: sipnab's stderr.
    fn inventory(addr: &str, pki: &TestPki) -> Result<String, TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = pki.dir.path();
        let token = dir.join("hub.token");
        std::fs::write(&token, "not-a-real-token\n")?;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        let hosts = dir.join("fleet.toml");
        std::fs::write(
            &hosts,
            format!(
                "[[host]]\nname = \"hub\"\nurl = \"https://{addr}\"\ntoken_file = \"{}\"\nca_file = \"{}\"\n",
                token.display(),
                pki.ca_file
            ),
        )?;
        let (stderr, code) = run_until_exit(
            &[
                "fleet",
                "inventory",
                "--hosts",
                &hosts.to_string_lossy(),
                "--timeout",
                "5",
                "--tls-profile",
                "cnsa2",
            ],
            test_timeout(30),
        )?;
        assert!(code.is_some(), "the run must end:\n{stderr}");
        Ok(stderr)
    }

    /// S5. Under cnsa2 the inventory client agrees ML-KEM-1024 with a CNSA
    /// 2.0 instance.
    #[test]
    fn s_inventory_agrees_the_profile() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("inventory-cnsa2")?;
        let (addr, seen) = collector(tls_pki::cnsa2_provider(), &pki)?;
        let _ = inventory(&addr, &pki)?;
        let (group, bytes) = seen.recv_timeout(test_timeout(30))??;
        assert_eq!(
            group,
            Some(rustls::NamedGroup::MLKEM1024),
            "fleet inventory under cnsa2 agrees ML-KEM-1024"
        );
        assert!(bytes > 0, "the request was sent");
        Ok(())
    }

    /// F12. Under cnsa2 the inventory client is refused by an instance
    /// without ML-KEM-1024, and its report names the profile.
    #[test]
    fn f_inventory_and_a_hybrid_instance_do_not_agree() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("inventory-hybrid")?;
        let (addr, seen) = collector(tls_pki::provider(), &pki)?;
        let stderr = inventory(&addr, &pki)?;
        let saw = seen.recv_timeout(test_timeout(30))?;
        assert!(saw.is_err(), "no handshake: {saw:?}");
        assert!(
            stderr.contains(PROFILE),
            "the report names the profile:\n{stderr}"
        );
        Ok(())
    }
}

/// The vCon commands that exit before a capture starts: `--vcon-forward`,
/// `--vcon-fetch` and `--vcon-audio-fetch` each build an HTTPS client and
/// exit early in `main`, so each must find the profile already installed.
#[cfg(all(feature = "vcon", any(feature = "hep", feature = "api")))]
mod vcon_clients {
    use super::tls_pki;
    use super::{PROFILE, TestError, collector, run_until_exit, test_timeout};

    /// A synthetic vCon uuid.
    const UUID: &str = "018bcfe5-6800-8a6b-a667-78f1c52138a1";

    /// Run `sipnab args... --no-config --tls-profile cnsa2` against the
    /// collector at `addr`, which has the default rustls groups (no
    /// ML-KEM-1024), and assert the handshake is refused and the error
    /// names the profile.
    fn assert_hybrid_server_refused(
        addr: &str,
        seen: &std::sync::mpsc::Receiver<super::Seen>,
        args: &[&str],
    ) -> Result<(), TestError> {
        let mut argv = args.to_vec();
        argv.extend(["--no-config", "--tls-profile", "cnsa2"]);
        let (stderr, code) = run_until_exit(&argv, test_timeout(60))?;
        assert!(
            matches!(code, Some(c) if c != 0),
            "{argv:?} must fail against {addr}, got {code:?}:\n{stderr}"
        );
        let saw = seen
            .recv_timeout(test_timeout(30))
            .map_err(|e| format!("{argv:?} never reached the server at {addr} ({e}):\n{stderr}"))?;
        assert!(
            saw.is_err(),
            "{argv:?} must not complete a handshake with a hybrid server: {saw:?}"
        );
        assert!(
            stderr.contains(PROFILE),
            "{argv:?}: the error names the profile:\n{stderr}"
        );
        Ok(())
    }

    /// A private (0600) credential file in `dir` holding `line`: the store
    /// commands refuse to start without one. Synthetic.
    fn auth_file(dir: &std::path::Path, line: &str) -> Result<String, TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("auth");
        std::fs::write(&path, line)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// F14. `--vcon-fetch` under cnsa2 refuses a store without ML-KEM-1024.
    #[test]
    fn f_vcon_fetch_refuses_a_hybrid_store() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("vcon-fetch-hybrid")?;
        let (addr, seen) = collector(tls_pki::provider(), &pki)?;
        let out = pki.dir.path().join("out");
        let url = format!("https://{addr}/{{uuid}}");
        let auth = auth_file(pki.dir.path(), "not-a-real-token\n")?;
        assert_hybrid_server_refused(
            &addr,
            &seen,
            &[
                "--vcon-fetch",
                UUID,
                "--allow-http",
                "--vcon-fetch-url",
                &url,
                "--vcon-fetch-ca",
                &pki.ca_file,
                "--vcon-fetch-kind",
                "conserver",
                "--vcon-fetch-auth-file",
                &auth,
                "--vcon-fetch-out",
                &out.to_string_lossy(),
            ],
        )
    }

    /// F15. `--vcon-forward` under cnsa2 refuses a store without
    /// ML-KEM-1024.
    #[test]
    fn f_vcon_forward_refuses_a_hybrid_store() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("vcon-forward-hybrid")?;
        let (addr, seen) = collector(tls_pki::provider(), &pki)?;
        let spool = pki.dir.path().join("spool");
        std::fs::create_dir(&spool)?;
        std::fs::write(
            spool.join(format!("{UUID}.vcon.json")),
            // One sipnab's own check passes, so the forwarder sends it.
            format!(
                "{{\"vcon\":\"0.4.0\",\"uuid\":\"{UUID}\",\
                 \"created_at\":\"2026-01-05T12:00:00Z\",\"parties\":[],\"dialog\":[],\
                 \"attachments\":[],\"analysis\":[]}}"
            ),
        )?;
        let url = format!("https://{addr}/v1/vcons");
        let auth = auth_file(pki.dir.path(), "Authorization: Bearer not-a-real-token\n")?;
        assert_hybrid_server_refused(
            &addr,
            &seen,
            &[
                "--vcon-forward",
                &spool.to_string_lossy(),
                "--allow-http",
                "--vcon-forward-url",
                &url,
                "--vcon-forward-ca",
                &pki.ca_file,
                "--vcon-forward-auth-file",
                &auth,
                "--vcon-forward-timeout",
                "5",
                "--vcon-forward-once",
            ],
        )
    }

    /// F16. `--vcon-audio-fetch` under cnsa2 refuses a media server
    /// without ML-KEM-1024.
    #[test]
    fn f_vcon_audio_fetch_refuses_a_hybrid_media_server() -> Result<(), TestError> {
        let pki = tls_pki::mldsa87_pki("vcon-audio-hybrid")?;
        let (addr, seen) = collector(tls_pki::provider(), &pki)?;
        let container = pki.dir.path().join("call.vcon.json");
        std::fs::write(
            &container,
            format!(
                "{{\"vcon\":\"0.0.1\",\"uuid\":\"{UUID}\",\"dialog\":[{{\"type\":\"recording\",\
                 \"url\":\"https://{addr}/call.wav\",\"mediatype\":\"audio/x-wav\",\
                 \"content_hash\":\"sha512-x\"}}]}}"
            ),
        )?;
        let out = pki.dir.path().join("out");
        assert_hybrid_server_refused(
            &addr,
            &seen,
            &[
                "--vcon-audio-fetch",
                &container.to_string_lossy(),
                "--vcon-audio-fetch-out",
                &out.to_string_lossy(),
                "--vcon-audio-fetch-ca",
                &pki.ca_file,
            ],
        )
    }
}

#[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
include!("support/child_lifetime.rs");
