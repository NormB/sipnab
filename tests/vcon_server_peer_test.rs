// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! sipnab's vCon forwarder and fetcher against a real vcon-server, when one
//! is named.
//!
//! `vcon_forward_test` holds the forwarder's contract against a fake store
//! this crate writes. A fake agrees only with what its author believed the
//! store does, so this file runs the commands of
//! [Store sipnab's vCons in vcon-server](../docs/vcon-server-store.md) against the
//! store itself: a vcon-server release binary (<https://vcon-server.com>),
//! started here on loopback with a private CA, a tenant and a write key of
//! its own. Set `SIPNAB_VCON_SERVER` to that binary to run it:
//!
//! ```text
//! SIPNAB_VCON_SERVER=/path/to/vcon-server cargo nextest run --features full --test vcon_server_peer_test
//! ```
//!
//! Unset, each test says how to run it and is counted as skipped: CI has no
//! vcon-server, and a test that needs one is opt-in rather than faked.
//! Run on 2026-12-12 against vcon-server 0.4.24 (aarch64), every test passed.

#![cfg(all(feature = "vcon", unix))]

use std::io::BufRead;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[path = "../src/test_prereq.rs"]
mod test_prereq;
#[path = "support/tls_pki.rs"]
mod tls_pki;

include!("support/child_lifetime.rs");

type TestError = Box<dyn std::error::Error>;

/// Names the vcon-server binary to test against.
const ENV_VAR: &str = "SIPNAB_VCON_SERVER";

/// The named binary, or `None` after saying how to name one.
fn real_server() -> Result<Option<PathBuf>, TestError> {
    match std::env::var_os(ENV_VAR).map(PathBuf::from) {
        Some(p) if p.is_file() => Ok(Some(p)),
        Some(p) => Err(format!("{ENV_VAR}={} is not a file", p.display()).into()),
        None => Ok(test_prereq::check(
            "vcon-server",
            test_prereq::Need::Optional(
                "a real vcon-server is opt-in: set SIPNAB_VCON_SERVER=/path/to/vcon-server to run it.",
            ),
            Err::<PathBuf, String>(format!("{ENV_VAR} is not set")),
        )?),
    }
}

/// A vcon-server serving HTTPS on loopback, stopped on drop.
struct Server {
    child: Child,
    /// Holds the configuration, the data, the CA and the key file.
    dir: tempfile::TempDir,
    _pki: tls_pki::TestPki,
    ca_file: String,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// Set a store up as the guide does: a configuration, a master key, a
    /// tenant and a key with the write and read scopes; then serve it.
    fn start(bin: &Path) -> Result<Self, TestError> {
        let dir = tempfile::tempdir()?;
        let pki = tls_pki::test_pki("vcon-server")?;
        let data = dir.path().join("data");
        std::fs::create_dir(&data)?;
        let master = dir.path().join("master.key");
        std::fs::write(&master, master_key()?)?;
        std::fs::set_permissions(&master, std::fs::Permissions::from_mode(0o400))?;
        let config = dir.path().join("vcon-server.toml");
        std::fs::write(
            &config,
            format!(
                "listen = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nmaster_key = \"{}\"\n\n[tls]\ncert = \"{}\"\nkey = \"{}\"\n",
                data.display(),
                master.display(),
                pki.cert,
                pki.key
            ),
        )?;
        let tenant = admin(bin, &config, &["tenant", "create", "sipnab"])?;
        let tenant = json_field(&tenant, "id")?;
        let key = admin(
            bin,
            &config,
            &[
                "key",
                "create",
                "--tenant",
                &tenant,
                "--scope",
                "write",
                "--scope",
                "read",
                "--label",
                "sipnab",
                "--expires-days",
                "1",
            ],
        )?;
        let token = json_field(&key, "token")?;
        let auth = dir.path().join("vcon-server.auth");
        std::fs::write(&auth, format!("Authorization: Bearer {token}\n"))?;
        std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600))?;

        let mut child = Command::new(bin)
            .args(["serve", "--config"])
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .tied_to_test()
            .spawn()?;
        // The server binds the port the kernel picks and logs it as
        // `serving listen=<addr>`; reading it back holds no port in between.
        let log = child.stderr.take().ok_or("no stderr pipe")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(log).lines().map_while(Result::ok) {
                if let Some(rest) = line.split("serving listen=").nth(1) {
                    let _ = tx.send(rest.split_whitespace().next().unwrap_or("").to_owned());
                }
            }
        });
        let listen = rx.recv_timeout(Duration::from_secs(30));
        let mut server = Self {
            child,
            ca_file: pki.ca_file.clone(),
            _pki: pki,
            dir,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        };
        server.addr = listen
            .map_err(|_| "vcon-server did not log `serving listen=` within 30 s")?
            .parse()?;
        Ok(server)
    }

    fn auth(&self) -> String {
        self.dir
            .path()
            .join("vcon-server.auth")
            .display()
            .to_string()
    }

    /// The ingest endpoint, as the guide names it.
    fn ingest_url(&self) -> String {
        format!("https://{}/vcons", self.addr)
    }
}

/// 32 bytes from the OS, the size of the master key vcon-server reads.
fn master_key() -> Result<Vec<u8>, TestError> {
    use std::io::Read;
    let mut key = vec![0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    Ok(key)
}

/// Run a vcon-server administration command and return its standard output.
fn admin(bin: &Path, config: &Path, args: &[&str]) -> Result<String, TestError> {
    let out = Command::new(bin)
        .args(args)
        .arg("--config")
        .arg(config)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "vcon-server {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

/// One string member of the JSON object `text`.
fn json_field(text: &str, name: &str) -> Result<String, TestError> {
    let value: serde_json::Value = serde_json::from_str(text.trim())?;
    value[name]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("no string {name} in {text}").into())
}

/// Run sipnab; standard error and the exit code.
fn sipnab(args: &[&str]) -> Result<(String, Option<i32>), TestError> {
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("SIPNAB_VCON_FORWARD_AUTH")
        .output()?;
    Ok((
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    ))
}

/// Export the committed synthetic call into `spool`; the one container's name.
fn export(spool: &Path) -> Result<String, TestError> {
    let fixture = format!(
        "{}/tests/fixtures/sip_call.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let spool_arg = spool.display().to_string();
    let (err, code) = sipnab(&[
        "-N",
        "-q",
        "-I",
        &fixture,
        "--export-vcon-when",
        "state == 'Completed'",
        "--export-vcon-dir",
        &spool_arg,
    ])?;
    assert_eq!(code, Some(0), "{err}");
    let names = sipnab::app::vcon_forward::pending(spool)?;
    assert_eq!(names.len(), 1, "{names:?}");
    Ok(names[0].clone())
}

/// The guide's forwarder command, one pass.
fn forward(server: &Server, spool: &Path) -> Result<(String, Option<i32>), TestError> {
    let spool = spool.display().to_string();
    let url = server.ingest_url();
    let auth = server.auth();
    sipnab(&[
        "--vcon-forward",
        &spool,
        "--vcon-forward-url",
        &url,
        "--vcon-forward-auth-file",
        &auth,
        "--vcon-forward-ca",
        &server.ca_file,
        "--vcon-forward-content-type",
        "application/vcon",
        "--vcon-forward-once",
    ])
}

/// A container sipnab wrote is stored with `201`, and the guide's fetch
/// reads back the same bytes.
#[test]
fn a_forwarded_vcon_is_stored_and_reads_back_byte_for_byte() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    let server = Server::start(&bin)?;
    let work = tempfile::tempdir()?;
    let spool = work.path().join("spool");
    let name = export(&spool)?;
    let sent = std::fs::read(spool.join(&name))?;
    let uuid = json_field(&String::from_utf8(sent.clone())?, "uuid")?;

    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(0), "{err}");
    assert!(
        err.contains(&format!("{} answered 201", server.ingest_url())),
        "the store must answer 201 Created: {err}"
    );
    assert!(spool.join("delivered").join(&name).exists(), "{err}");

    let out = work.path().join("fetched");
    let out_arg = out.display().to_string();
    let template = format!("https://{}/vcons/{{uuid}}", server.addr);
    let auth = server.auth();
    let (err, code) = sipnab(&[
        "--vcon-fetch",
        &uuid,
        "--vcon-fetch-url",
        &template,
        "--vcon-fetch-auth-file",
        &auth,
        "--vcon-fetch-ca",
        &server.ca_file,
        "--vcon-fetch-out",
        &out_arg,
    ])?;
    assert_eq!(code, Some(0), "{err}");
    let fetched = std::fs::read(out.join(format!("{uuid}.vcon.json")))?;
    assert_eq!(fetched, sent, "the store must give back what sipnab sent");
    Ok(())
}

/// The store answers `409` to a changed container under a uuid it holds,
/// and the forwarder files it under `failed` and exits 1, as the guide says.
#[test]
fn a_changed_container_under_a_held_uuid_is_refused_with_409() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    let server = Server::start(&bin)?;
    let work = tempfile::tempdir()?;
    let spool = work.path().join("spool");
    let name = export(&spool)?;
    let original = std::fs::read_to_string(spool.join(&name))?;
    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(0), "{err}");

    let mut changed: serde_json::Value = serde_json::from_str(&original)?;
    changed["subject"] = serde_json::Value::from("changed after delivery");
    std::fs::write(spool.join(&name), serde_json::to_vec(&changed)?)?;
    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("answered 409"), "{err}");
    assert!(spool.join("failed").join(&name).exists(), "{err}");
    Ok(())
}

/// The store answers `422` to a container that breaks a rule it checks, here
/// one with no `uuid`. The forwarder files it under `failed` and exits 1,
/// and the record beside it holds the problem type, as the guide says.
#[test]
fn a_container_without_a_uuid_is_refused_with_422() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    let server = Server::start(&bin)?;
    let work = tempfile::tempdir()?;
    let spool = work.path().join("spool");
    let name = export(&spool)?;
    let mut broken: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(spool.join(&name))?)?;
    broken
        .as_object_mut()
        .ok_or("the container is not an object")?
        .remove("uuid");
    std::fs::write(spool.join(&name), serde_json::to_vec(&broken)?)?;

    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains(&format!(
            "answered 422; moved to '{}' beside {name}.error.json",
            spool.join("failed").display()
        )),
        "{err}"
    );
    assert!(spool.join("failed").join(&name).exists(), "{err}");
    let record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        spool.join("failed").join(format!("{name}.error.json")),
    )?)?;
    assert_eq!(record["status"], 422, "{record}");
    let body: serde_json::Value =
        serde_json::from_str(record["body"].as_str().ok_or("the record has no body")?)?;
    assert_eq!(
        body["type"], "https://vcon-server.com/problems/missing-uuid",
        "{body}"
    );

    // Nothing is left to send, so a second pass sends nothing and exits 0.
    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("answered"), "{err}");
    Ok(())
}

/// A wrong key is a stop: exit 3, the container stays in the spool.
#[test]
fn a_wrong_key_stops_with_exit_3_and_keeps_the_container() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    let server = Server::start(&bin)?;
    std::fs::write(server.auth(), "Authorization: Bearer vcs_not_a_key\n")?;
    let work = tempfile::tempdir()?;
    let spool = work.path().join("spool");
    let name = export(&spool)?;
    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(3), "{err}");
    assert!(spool.join(&name).exists(), "{err}");
    Ok(())
}
