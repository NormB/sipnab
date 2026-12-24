// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab cert create`, and the first try of the REST API that the README
//! gives, over HTTPS.
//!
//! The tests connect to a real `sipnab --api` with a client that trusts the
//! `ca.pem` the command wrote, and nothing else.

#![cfg(all(unix, feature = "api"))]

#[path = "support/markdown.rs"]
mod markdown;
#[path = "support/server.rs"]
mod server;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject as _};
use server::{ApiServer, TestError};

const BIN: &str = env!("CARGO_BIN_EXE_sipnab");

/// `sipnab cert create --dir <dir>` with `more`.
fn create(dir: &Path, more: &[&str]) -> Result<Output, TestError> {
    Ok(Command::new(BIN)
        .args(["cert", "create", "--dir"])
        .arg(dir)
        .args(more)
        .output()?)
}

/// `path` as text, for a command line.
fn text(path: &Path) -> Result<&str, TestError> {
    Ok(path.to_str().ok_or("a UTF-8 path")?)
}

/// `GET /health` at `addr` as the client that connects to `name` and trusts
/// `ca` alone: the status line, and the TLS version and group agreed.
fn health(
    addr: &str,
    name: &str,
    ca: &Path,
) -> Result<(String, rustls::ProtocolVersion, rustls::NamedGroup), TestError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(ca)?)?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let conn =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from(name.to_string())?)?;
    let mut tls = rustls::StreamOwned::new(conn, std::net::TcpStream::connect(addr)?);
    write!(
        tls,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut answer = String::new();
    tls.read_to_string(&mut answer)?;
    Ok((
        answer.lines().next().unwrap_or_default().to_string(),
        tls.conn.protocol_version().ok_or("a TLS version")?,
        tls.conn
            .negotiated_key_exchange_group()
            .ok_or("a key exchange group")?
            .name(),
    ))
}

/// The pair serves the API, a client that trusts `ca.pem` alone takes it
/// for each name in it and for no other, and the connection is TLS 1.3 with
/// the hybrid post-quantum group.
#[test]
fn the_certificate_serves_and_a_client_trusts_it() -> Result<(), TestError> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("tls");
    let made = create(&dir, &[])?;
    assert_eq!(made.status.code(), Some(0), "{made:?}");
    let [ca, cert, key] = ["ca.pem", "cert.pem", "key.pem"].map(|name| dir.join(name));
    assert_eq!(
        std::fs::metadata(&key)?.permissions().mode() & 0o777,
        0o600,
        "only the owner reads the key"
    );
    let srv = ApiServer::spawn_unsettled(&[
        "--api-tls-cert",
        text(&cert)?,
        "--api-tls-key",
        text(&key)?,
    ])?;
    for name in ["localhost", "127.0.0.1", "::1"] {
        let (status, version, group) = health(&srv.addr, name, &ca)?;
        assert!(status.contains(" 200 "), "{name}: {status}");
        assert_eq!(version, rustls::ProtocolVersion::TLSv1_3, "{name}");
        assert_eq!(group, rustls::NamedGroup::X25519MLKEM768, "{name}");
    }
    let other = health(&srv.addr, "capture.example.net", &ca);
    assert!(other.is_err(), "a name that is not in the certificate");
    Ok(())
}

/// What `key.pem` signs is refused by a client that trusts `ca.pem`, for the
/// server's own name too: a stolen key does not make its holder every server
/// that client connects to. No file holds the key of the authority.
#[test]
fn the_written_key_signs_nothing_a_client_takes() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let made = create(dir.path(), &[])?;
    assert!(made.status.success(), "{made:?}");
    let file = |name: &str| dir.path().join(name);
    let ca = CertificateDer::from_pem_file(file("ca.pem"))?;
    let server = CertificateDer::from_pem_file(file("cert.pem"))?;
    let verify = |leaf: &CertificateDer<'_>, between: &[CertificateDer<'_>]| {
        let anchor = webpki::anchor_from_trusted_cert(&ca)?;
        webpki::EndEntityCert::try_from(leaf)?
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &[anchor],
                between,
                rustls::pki_types::UnixTime::now(),
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .map(|_| ())
    };
    assert_eq!(verify(&server, &[]), Ok(()), "the server's certificate");

    let key = std::fs::read_to_string(file("key.pem"))?;
    assert_eq!(key.matches("PRIVATE KEY-----").count(), 2, "one key");
    for name in ["ca.pem", "cert.pem"] {
        let text = std::fs::read_to_string(file(name))?;
        assert!(!text.contains("PRIVATE KEY"), "{name} holds a key");
    }
    // The issuer as the server's certificate names itself, then as the
    // authority does.
    for (organization, common_name) in [
        ("sipnab cert create", "localhost"),
        ("sipnab cert create", "sipnab cert create authority"),
    ] {
        let mut issuer = rcgen::CertificateParams::default();
        issuer.distinguished_name = rcgen::DistinguishedName::new();
        issuer
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, organization);
        issuer
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let issuer = rcgen::Issuer::new(issuer, rcgen::KeyPair::from_pem(&key)?);
        let forged = rcgen::CertificateParams::new(["localhost".to_string()])?
            .signed_by(&rcgen::KeyPair::generate()?, &issuer)?;
        for between in [&[][..], std::slice::from_ref(&server)] {
            assert!(
                verify(forged.der(), between).is_err(),
                "{common_name} signed a certificate the client takes"
            );
        }
    }
    Ok(())
}

/// `--name` replaces the default names, `--days` sets the expiry, and the
/// command says both.
#[test]
fn the_names_and_the_expiry_are_the_ones_asked_for() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let asked = ["--name", "capture.example.net", "--name", "192.0.2.10"];
    let before = chrono::Utc::now().date_naive();
    let made = create(dir.path(), &[&asked[..], &["--days", "30"]].concat())?;
    let after = chrono::Utc::now().date_naive();
    let said = String::from_utf8(made.stdout)?;
    assert!(
        said.contains("capture.example.net, 192.0.2.10"),
        "the names: {said}"
    );
    let expires: Vec<_> = [before, after]
        .iter()
        .map(|day| *day + chrono::Days::new(30))
        .collect();
    assert!(
        expires.iter().any(|day| said.contains(&day.to_string())),
        "the expiry: {said}"
    );
    let cert = CertificateDer::from_pem_file(dir.path().join("cert.pem"))?;
    assert!(
        expires.iter().any(|day| {
            // UTCTime, as RFC 5280 writes a date before 2050.
            let der = day.format("%y%m%d000000Z").to_string();
            cert.windows(der.len()).any(|w| w == der.as_bytes())
        }),
        "the certificate expires on the day the command says"
    );
    let verified = webpki::EndEntityCert::try_from(&cert)?;
    for (name, valid) in [
        ("capture.example.net", true),
        ("192.0.2.10", true),
        ("localhost", false),
    ] {
        let name_ok = verified
            .verify_is_valid_for_subject_name(&ServerName::try_from(name)?)
            .is_ok();
        assert_eq!(name_ok, valid, "{name}");
    }
    Ok(())
}

/// A second run changes nothing, exits 2 and names the file.
#[test]
fn a_second_run_overwrites_nothing() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let made = create(dir.path(), &[])?;
    assert!(made.status.success(), "{made:?}");
    let read = |name: &str| std::fs::read(dir.path().join(name));
    let files = ["ca.pem", "cert.pem", "key.pem"];
    let before = files.map(|name| read(name).ok());
    assert!(before.iter().all(Option::is_some), "three files");
    let again = create(dir.path(), &["--name", "other.example.net"])?;
    assert_eq!(again.status.code(), Some(2), "a second run is refused");
    let said = String::from_utf8(again.stderr)?;
    assert!(said.contains("cert.pem' exists"), "{said}");
    assert_eq!(files.map(|name| read(name).ok()), before, "a file changed");
    Ok(())
}

/// The commands of the README's "Serve the REST API, metrics and MCP", in
/// their order and as a reader pastes them, answer over HTTPS. Two things are
/// not the reader's: the port, which the system picks, and that the server
/// runs in the background of the one shell.
#[test]
fn the_readme_quick_start_answers_over_https() -> Result<(), TestError> {
    let readme = include_str!("../README.md");
    let start = readme
        .find("### Serve the REST API, metrics and MCP")
        .ok_or("the README section")?;
    let blocks: Vec<String> = markdown::fences(&readme[start..])
        .into_iter()
        .map(|f| f.body)
        .take(4)
        .collect();
    let [key, cert, serve, ask] = blocks.as_slice() else {
        return Err(format!("four commands, got {blocks:?}").into());
    };
    assert!(key.contains("export SIPNAB_API_KEY="), "{key}");
    assert!(cert.contains("sipnab cert create"), "{cert}");
    assert!(serve.contains("--api 127.0.0.1:8080"), "{serve}");
    assert!(ask.contains("https://127.0.0.1:8080/"), "{ask}");

    let dir = tempfile::tempdir()?;
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/pcap-samples/sip-problem-call.pcap"
        ),
        dir.path().join("sip-problem-call.pcap"),
    )?;
    let script = format!(
        "set -eu\n{key}\n{cert}\n{serve} >serve.log 2>&1 &\n\
         trap 'kill $!' EXIT\n\
         for _ in $(seq 100); do\n  \
         port=$(sed -n 's/.*REST API listening on 127.0.0.1:\\([0-9]*\\).*/\\1/p' serve.log)\n  \
         if [ -n \"$port\" ] && answer=$({ask} -sf); then echo \"$answer\"; exit 0; fi\n  \
         sleep 0.2\ndone\ncat serve.log >&2\nexit 1\n",
        key = key.trim(),
        cert = cert.trim(),
        serve = serve.trim().replace("127.0.0.1:8080", "127.0.0.1:0"),
        ask = ask.trim().replace("127.0.0.1:8080", "127.0.0.1:$port"),
    );
    let bin = Path::new(BIN).parent().ok_or("the binary's directory")?;
    let path = format!("{}:{}", text(bin)?, std::env::var("PATH")?);
    let out = Command::new("bash")
        .args(["-c", &script])
        .current_dir(dir.path())
        .env("PATH", path)
        .env("SIPNAB_LOG", "info")
        .env("NO_COLOR", "1")
        .env_remove("SIPNAB_API_KEY")
        .output()?;
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("busy-3a2b1c@192.0.2.30"), "{said}");
    Ok(())
}
