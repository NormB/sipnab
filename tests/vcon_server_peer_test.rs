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
//! Run on 2026-12-12 against vcon-server 0.4.24 (aarch64), every test then
//! in this file passed. Run on 2026-12-16 against the vcon-server 0.5.0
//! release binary (aarch64), which checks a container by the rules of the
//! vCon version it names, every test passed: the store took every container
//! in both syntaxes sipnab writes, `0.5.0` and the deprecated `0.4.0` of
//! `[vcon] syntax`. Run the same day against the 0.4.27 release binary, which
//! checks no version's rules, every test passed but the one that expects a
//! `422`, which is skipped for a store older than 0.5.0. Run again on
//! 2026-12-16 against the 0.5.0 release binary once `--redact` wrote core-05
//! references: every test passed, and the store's masked view read each
//! redacted name as `name redacted`. Run on 2026-12-17 against the 0.5.0
//! release binary with `signatures.require` on and sipnab's RSA signing key
//! trusted: the store verified and stored the `RS256` container, stored the
//! `RSA-OAEP` one, and refused the one signed by an untrusted key.

#![cfg(all(feature = "vcon", unix))]

use std::io::BufRead;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[path = "support/pcap_build.rs"]
mod pcap_build;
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
        Self::start_with(bin, None)
    }

    /// [`Self::start`], and with `trusted_keys`, a JWK Set, the store's
    /// `[signatures]` table set to require a signature by one of those keys
    /// and the tenant's `encrypted_vcons` set to `accept`: a store that
    /// requires signatures refuses an encrypted container otherwise, since
    /// it cannot read the signature inside.
    fn start_with(bin: &Path, trusted_keys: Option<&str>) -> Result<Self, TestError> {
        let dir = tempfile::tempdir()?;
        let pki = tls_pki::test_pki("vcon-server")?;
        let data = dir.path().join("data");
        std::fs::create_dir(&data)?;
        let master = dir.path().join("master.key");
        std::fs::write(&master, master_key()?)?;
        std::fs::set_permissions(&master, std::fs::Permissions::from_mode(0o400))?;
        let config = dir.path().join("vcon-server.toml");
        let mut text = format!(
            "listen = \"127.0.0.1:0\"\ndata_dir = \"{}\"\nmaster_key = \"{}\"\n\n[tls]\ncert = \"{}\"\nkey = \"{}\"\n",
            data.display(),
            master.display(),
            pki.cert,
            pki.key
        );
        if let Some(jwks) = trusted_keys {
            let keys = dir.path().join("trusted-keys.jwks");
            std::fs::write(&keys, jwks)?;
            text.push_str(&format!(
                "\n[signatures]\ntrusted_keys = \"{}\"\nrequire = true\n",
                keys.display()
            ));
        }
        std::fs::write(&config, text)?;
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
        let admin_auth = dir.path().join("tenant-admin.auth");
        if trusted_keys.is_some() {
            let key = admin(
                bin,
                &config,
                &[
                    "key",
                    "create",
                    "--tenant",
                    &tenant,
                    "--scope",
                    "tenant_admin",
                    "--label",
                    "settings",
                    "--expires-days",
                    "1",
                ],
            )?;
            let token = json_field(&key, "token")?;
            std::fs::write(&admin_auth, format!("Authorization: Bearer {token}\n"))?;
        }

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
        if trusted_keys.is_some() {
            let out = Command::new("curl")
                .args(["-sS", "--fail-with-body", "--cacert", &server.ca_file])
                .args(["-X", "PUT", "-H", "Content-Type: application/json", "-H"])
                .arg(format!("@{}", admin_auth.display()))
                .args(["--data", r#"{"encrypted_vcons": "accept"}"#])
                .arg(format!("https://{}/tenant/settings", server.addr))
                .output()
                .map_err(|e| {
                    format!("the tenant setting is set with curl, which did not run: {e}")
                })?;
            assert!(
                out.status.success(),
                "PUT /tenant/settings: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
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
        "--allow-http",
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
        "--allow-http",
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

/// Every capture file committed under `tests/fixtures` and
/// `tests/pcap-samples`.
fn captures() -> Result<Vec<PathBuf>, TestError> {
    let mut found = Vec::new();
    for dir in ["tests/fixtures", "tests/pcap-samples"] {
        for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(dir))? {
            let path = entry?.path();
            let is_capture = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "pcap" | "pcapng" | "cap"));
            if is_capture {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The two syntaxes sipnab writes: the default, and the deprecated one of
/// `[vcon] syntax = "0.4.0"`.
const SYNTAXES: [&str; 2] = ["0.5.0", "0.4.0"];

/// The `[vcon]` section that writes `syntax`.
fn section(syntax: &str) -> String {
    format!("[vcon]\nsyntax = \"{syntax}\"\n\n")
}

/// Whether the store checks a container by the rules of the version it
/// names, which vcon-server does from 0.5.0.
fn validates_by_version(bin: &Path) -> Result<bool, TestError> {
    let out = Command::new(bin).arg("--version").output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut numbers = text
        .split_whitespace()
        .last()
        .unwrap_or("")
        .split('.')
        .map(|n| n.parse::<u32>().unwrap_or(0));
    let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
    Ok(version >= (0, 5))
}

/// Export every call of `capture` into `spool` in `syntax`, with `extra`
/// flags. A capture that holds no call writes nothing.
fn export_calls(
    capture: &Path,
    spool: &Path,
    extra: &[&str],
    syntax: &str,
) -> Result<(), TestError> {
    let home = tempfile::tempdir()?;
    let config = home.path().join("sipnab.toml");
    std::fs::write(&config, section(syntax))?;
    let config = config.display().to_string();
    let capture = capture.display().to_string();
    let spool = spool.display().to_string();
    let mut args = vec!["-N", "-q", "--config", &config, "-I", &capture];
    args.extend(extra);
    args.extend([
        "--export-vcon-when",
        "call_id =~ '.'",
        "--export-vcon-dir",
        &spool,
    ]);
    sipnab(&args)?;
    Ok(())
}

/// Run sipnab over `capture` with the configuration `config`, which holds
/// the `[[vcon.rule]]` that writes.
fn run_rules(home: &Path, capture: &Path, config: &str) -> Result<(), TestError> {
    let path = home.join("rules.toml");
    std::fs::write(&path, config)?;
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["-N", "--no-cli-print", "-I"])
        .arg(capture)
        .arg("--config")
        .arg(&path)
        .env("HOME", home)
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

/// Forward `spool` once and count what the store took.
///
/// Fails on any container the store refused, naming the file and the store's
/// answer. A `409` is not a refusal of the container: two captures that hold
/// the same packets of one call give it one uuid, and the store holds it
/// already.
fn stored(server: &Server, spool: &Path) -> Result<usize, TestError> {
    let (err, _) = forward(server, spool)?;
    let mut refused = Vec::new();
    let failed = spool.join("failed");
    if failed.is_dir() {
        for entry in std::fs::read_dir(&failed)? {
            let path = entry?.path();
            if !path.to_string_lossy().ends_with(".error.json") {
                continue;
            }
            let record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            if record["status"] != 409 {
                refused.push(format!(
                    "{}: {} {}",
                    record["file"], record["status"], record["body"]
                ));
            }
        }
    }
    assert!(
        refused.is_empty(),
        "the store refused {} container(s):\n{}\n{err}",
        refused.len(),
        refused.join("\n")
    );
    let left = sipnab::app::vcon_forward::pending(spool)?;
    assert!(left.is_empty(), "not sent: {left:?}\n{err}");
    let delivered = spool.join("delivered");
    Ok(if delivered.is_dir() {
        std::fs::read_dir(delivered)?.count()
    } else {
        0
    })
}

/// The store takes every container sipnab writes from every committed
/// capture, in each syntax: answered calls, failed ones, forked legs,
/// transfers, text messages and captures that begin mid-call. It holds a
/// container to every rule it checks of the draft its `vcon` member names,
/// so one refusal here is a rule sipnab's writer breaks.
#[test]
fn every_call_of_every_committed_capture_is_stored() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    for syntax in SYNTAXES {
        let server = Server::start(&bin)?;
        let work = tempfile::tempdir()?;
        let spool = work.path().join("spool");
        for capture in captures()? {
            export_calls(&capture, &spool, &[], syntax)?;
        }
        let names = sipnab::app::vcon_forward::pending(&spool)?;
        let written = names.len();
        assert!(
            written >= 40,
            "{syntax}: only {written} container(s) to send"
        );
        for name in &names {
            let container: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(spool.join(name))?)?;
            assert_eq!(container["vcon"], syntax, "{name}");
        }

        let taken = stored(&server, &spool)?;
        assert!(
            taken >= 40,
            "{syntax}: {taken} of {written} stored: the rest share a uuid with one of them"
        );
    }
    Ok(())
}

/// The store's masked view of the container it holds under `uuid`
/// (`GET /vcons/{uuid}?view=masked`), read with curl: sipnab's fetcher takes
/// only a container, and the view is a summary of one.
fn masked_view(server: &Server, uuid: &str) -> Result<serde_json::Value, TestError> {
    let out = Command::new("curl")
        .args(["-sS", "--fail-with-body", "--cacert", &server.ca_file, "-H"])
        .arg(format!("@{}", server.auth()))
        .arg(format!("https://{}/vcons/{uuid}?view=masked", server.addr))
        .output()
        .map_err(|e| format!("the masked view is read with curl, which did not run: {e}"))?;
    assert!(
        out.status.success(),
        "masked view of {uuid}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

/// What the store makes of a `0.5.0` container sipnab redacted: the
/// container has no note, as every reference has its entry, and the masked
/// view says each number, address and name holding a reference is redacted
/// rather than reading the reference as the value. Returns how many it said
/// so of.
fn references_read_as_redactions(
    server: &Server,
    name: &str,
    container: &serde_json::Value,
) -> Result<usize, TestError> {
    let report = sipnab::output::vcon_schema::validate(container);
    assert!(
        report.errors.is_empty() && report.notes.is_empty(),
        "{name}: {:?} {:?}",
        report.errors,
        report.notes
    );
    let uuid = container["uuid"].as_str().ok_or("no uuid")?;
    let view = masked_view(server, uuid)?;
    let lines = view["parties"].as_array().ok_or("no parties in the view")?;
    let parties = container["parties"].as_array().ok_or("no parties")?;
    assert_eq!(lines.len(), parties.len(), "{name}: {view}");
    let mut said = 0usize;
    for (party, line) in parties.iter().zip(lines) {
        let line = line.as_str().unwrap_or("");
        for (member, words) in [
            ("tel", "number redacted"),
            ("mailto", "address redacted"),
            ("name", "name redacted"),
        ] {
            let held = party[member]
                .as_str()
                .is_some_and(|v| v.contains("__REDACTED_REF_"));
            if held {
                assert!(
                    line.contains(words),
                    "{name}: {member} of {party} is {line:?}"
                );
                said += 1;
            }
        }
    }
    Ok(said)
}

/// The store takes what `--redact`, a deny header and `--retain-audio` make
/// of a call: references with `redacted_strings` and `redacted_from` (keyed
/// pseudonyms under `0.4.0`), the identity-only container, and a recording
/// inline. Each kind goes to a store of its own, because a call has one uuid
/// however it is written. The store's masked view reads sipnab's references
/// as redactions.
#[test]
fn redacted_withheld_and_audio_containers_are_stored() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    // A store older than 0.5.0 reads no `redacted_strings` in its masked view.
    let reads_references = validates_by_version(&bin)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let calls = [
        root.join("tests/fixtures/sip_call.pcap"),
        root.join("tests/fixtures/refer/refer-transfer.pcap"),
        root.join("tests/pcap-samples/sip-rtp-g711.pcap"),
        root.join("tests/pcap-samples/sip-problem-call.pcap"),
    ];
    // Each kind, with where a 0.5.0 container shows it and where a 0.4.0
    // one does.
    let kinds: [(&str, &[&str], [&str; 2]); 3] = [
        (
            "redacted",
            &["--redact"],
            ["/redacted_from/type", "/redacted/type"],
        ),
        (
            "withheld",
            &[
                "--content-deny-header",
                "User-Agent",
                "--content-deny-tombstone",
            ],
            ["/redacted_from/type", "/redacted/type"],
        ),
        (
            "audio",
            &["--retain-audio"],
            ["/dialog/0/body", "/dialog/0/body"],
        ),
    ];
    for (kind, flags, marks) in kinds {
        for (syntax, mark) in SYNTAXES.into_iter().zip(marks) {
            let server = Server::start(&bin)?;
            let work = tempfile::tempdir()?;
            let spool = work.path().join("spool");
            for capture in &calls {
                export_calls(capture, &spool, flags, syntax)?;
            }
            let names = sipnab::app::vcon_forward::pending(&spool)?;
            let mut marked = 0usize;
            let mut containers = Vec::new();
            for name in &names {
                let container: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(spool.join(name))?)?;
                assert_eq!(container["vcon"], syntax, "{name}");
                marked += usize::from(container.pointer(mark).is_some());
                containers.push((name, container));
            }
            assert!(marked > 0, "no {kind} {syntax} container among {names:?}");
            assert_eq!(stored(&server, &spool)?, names.len(), "{kind} {syntax}");
            if reads_references && kind == "redacted" && syntax == "0.5.0" {
                let mut said = 0usize;
                for (name, container) in &containers {
                    said += references_read_as_redactions(&server, name, container)?;
                }
                assert!(said > 0, "no party holds a reference in {names:?}");
            }
        }
    }
    Ok(())
}

/// The store takes what a `[[vcon.rule]]` writes: a call's legs in one
/// container with a Session Object each, key presses as events, the signed
/// form and the encrypted form. It validates the vCon inside a signed
/// container and stores an encrypted one without reading it.
#[test]
fn rule_written_containers_are_stored() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    for syntax in SYNTAXES {
        rule_written_containers_are_stored_in(&bin, syntax)?;
    }
    Ok(())
}

/// [`rule_written_containers_are_stored`] for one syntax.
fn rule_written_containers_are_stored_in(bin: &Path, syntax: &str) -> Result<(), TestError> {
    let server = Server::start(bin)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let home = tempfile::tempdir()?;
    let spool = home.path().join("spool");
    let rule = |name: &str, when: &str, extra: &str| {
        format!(
            "[[vcon.rule]]\nname = \"{name}\"\nwhen = \"{when}\"\ndir = \"{}\"\n{extra}\n",
            spool.display()
        )
    };
    let vcon = section(syntax);

    // Two legs of one call, in one container.
    let legs = home.path().join("legs.pcap");
    pcap_build::write_two_linked_legs(&legs)?;
    run_rules(
        home.path(),
        &legs,
        &format!(
            "{vcon}[sip]\nxcid_headers = [\"X-Call-ID\"]\n\n{}",
            rule("calls", "call_id =~ '.'", "grouping = \"call\"")
        ),
    )?;
    // Key presses from INFO.
    run_rules(
        home.path(),
        &root.join("tests/pcap-samples/DTMFsipinfo.pcap"),
        &format!(
            "{vcon}{}",
            rule(
                "keys",
                "call_id =~ '.'",
                "audio = \"omit\"\ndtmf_events = true",
            )
        ),
    )?;
    // One call signed, the other signed and encrypted.
    let fixtures = root.join("tests/fixtures/vcon-jose");
    let key = home.path().join("fake_grp.key");
    std::fs::copy(fixtures.join("fake_grp.key"), &key)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    let chain = home.path().join("chain.pem");
    let mut pem = String::new();
    for name in ["fake_grp.crt", "fake_div.crt", "fake_ca_root.crt"] {
        pem.push_str(&std::fs::read_to_string(fixtures.join(name))?);
    }
    std::fs::write(&chain, pem)?;
    let signing = format!(
        "sign_key = \"{}\"\nsign_cert = \"{}\"",
        key.display(),
        chain.display()
    );
    run_rules(
        home.path(),
        &root.join("tests/pcap-samples/sip-rtp-g711.pcap"),
        &format!(
            "{vcon}{}{}",
            rule(
                "signed",
                "call_id == '1-1966@10.0.2.20'",
                &format!("audio = \"inline\"\nsign_only = true\n{signing}")
            ),
            rule(
                "sealed",
                "call_id == '1-1968@10.0.2.20'",
                &format!(
                    "audio = \"inline\"\nencrypt_to = \"{}\"\n{signing}",
                    fixtures.join("fake_grp.crt").display()
                )
            ),
        ),
    )?;

    let names = sipnab::app::vcon_forward::pending(&spool)?;
    let (mut legs_in_one, mut keys, mut signed, mut sealed) = (0, 0, 0, 0);
    for name in &names {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(spool.join(name))?)?;
        // Two legs: a Session Object each under 0.5.0, and under both
        // syntaxes the attachment that says what tied them.
        let sessions = v["sessions"].as_array().map_or(0, Vec::len);
        let tied = v["attachments"]
            .as_array()
            .is_some_and(|a| a.iter().any(|a| a["purpose"] == "sipnab-call-legs"));
        legs_in_one += usize::from(tied && sessions == if syntax == "0.5.0" { 2 } else { 0 });
        // A key press: an Event Object, or a `party_history` entry.
        let pressed = |list: &serde_json::Value, member: &str| {
            list.as_array()
                .is_some_and(|e| e.iter().any(|e| e[member] == "keydown"))
        };
        keys += usize::from(if syntax == "0.5.0" {
            pressed(&v["events"], "type")
        } else {
            pressed(&v["dialog"][0]["party_history"], "event")
        });
        signed += usize::from(v.get("signatures").is_some());
        sealed += usize::from(v.get("ciphertext").is_some());
    }
    assert_eq!(
        (legs_in_one > 0, keys > 0, signed, sealed),
        (true, true, 1, 1),
        "{syntax}: {names:?}"
    );
    assert_eq!(stored(&server, &spool)?, names.len(), "{syntax}: {names:?}");
    Ok(())
}

/// The public key of the PEM RSA private key `pem` as a JWK Set of one
/// `RSA` key ([RFC 7518 section 6.3.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-6.3.1)),
/// the form of vcon-server's `signatures.trusted_keys`.
fn rsa_jwks(pem: &str) -> Result<String, TestError> {
    use base64::Engine as _;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body)?;
    let key = ring::rsa::KeyPair::from_pkcs8(&der)
        .or_else(|_| ring::rsa::KeyPair::from_der(&der))
        .map_err(|e| e.to_string())?;
    let public = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(key.public());
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(serde_json::json!({
        "keys": [{ "kty": "RSA", "n": b64(&public.n), "e": b64(&public.e) }]
    })
    .to_string())
}

/// With `signatures.require` on and the RSA public key of sipnab's
/// `sign_key` its one trusted key, the store verifies the `RS256` signature
/// of what a `sign_only` rule wrote and stores it, and stores what an
/// encrypting rule wrote (`RSA-OAEP`, `A256CBC-HS512`) under the tenant's
/// `encrypted_vcons = "accept"`. The same container signed `RS256` by a key
/// it does not trust is refused, so the signature was checked.
#[test]
fn an_rs256_container_verifies_where_signatures_are_required() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    if !validates_by_version(&bin)? {
        test_prereq::check(
            "vcon-server",
            test_prereq::Need::Optional(
                "vcon-server before 0.5.0 is not the release this test pins.",
            ),
            Err::<(), String>(format!("{ENV_VAR} names an older vcon-server")),
        )?;
        return Ok(());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixtures = root.join("tests/fixtures/vcon-jose");
    let server = Server::start_with(
        &bin,
        Some(&rsa_jwks(&std::fs::read_to_string(
            fixtures.join("fake_grp.key"),
        )?)?),
    )?;
    let home = tempfile::tempdir()?;
    let key = |name: &str| -> Result<PathBuf, TestError> {
        let path = home.path().join(name);
        std::fs::copy(fixtures.join(name), &path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(path)
    };
    let (trusted, stranger) = (key("fake_grp.key")?, key("other.key")?);
    let mut chain = String::new();
    for name in ["fake_grp.crt", "fake_div.crt", "fake_ca_root.crt"] {
        chain.push_str(&std::fs::read_to_string(fixtures.join(name))?);
    }
    let chain_file = home.path().join("chain.pem");
    std::fs::write(&chain_file, chain)?;
    let (spool, refused_spool) = (home.path().join("spool"), home.path().join("stranger"));
    let rule = |name: &str, call: &str, dir: &Path, extra: &str| {
        format!(
            "[[vcon.rule]]\nname = \"{name}\"\nwhen = \"call_id == '{call}'\"\ndir = \"{}\"\naudio = \"inline\"\n{extra}\n",
            dir.display()
        )
    };
    let signing = |key: &Path, cert: &Path| {
        format!(
            "sign_key = \"{}\"\nsign_cert = \"{}\"\n",
            key.display(),
            cert.display()
        )
    };
    run_rules(
        home.path(),
        &root.join("tests/pcap-samples/sip-rtp-g711.pcap"),
        &[
            rule(
                "signed",
                "1-1966@10.0.2.20",
                &spool,
                &format!("sign_only = true\n{}", signing(&trusted, &chain_file)),
            ),
            rule(
                "sealed",
                "1-1968@10.0.2.20",
                &spool,
                &format!(
                    "encrypt_to = \"{}\"\n{}",
                    fixtures.join("fake_grp.crt").display(),
                    signing(&trusted, &chain_file)
                ),
            ),
            rule(
                "stranger",
                "1-1966@10.0.2.20",
                &refused_spool,
                &format!(
                    "sign_only = true\n{}",
                    signing(&stranger, &fixtures.join("other.crt"))
                ),
            ),
        ]
        .concat(),
    )?;

    let names = sipnab::app::vcon_forward::pending(&spool)?;
    let mut algs = Vec::new();
    for name in &names {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(spool.join(name))?)?;
        if let Some(signature) = v["signatures"].get(0) {
            use base64::Engine as _;
            let protected: serde_json::Value = serde_json::from_slice(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(signature["protected"].as_str().unwrap_or_default())?,
            )?;
            algs.push(protected["alg"].clone());
        }
        if let Some(recipient) = v["recipients"].get(0) {
            algs.push(recipient["header"]["alg"].clone());
            algs.push(v["unprotected"]["enc"].clone());
        }
    }
    algs.sort_by_key(ToString::to_string);
    assert_eq!(
        algs,
        ["A256CBC-HS512", "RS256", "RSA-OAEP"].map(serde_json::Value::from),
        "{names:?}"
    );

    // The untrusted container first: it holds the uuid of the call the
    // trusted `signed` rule wrote, which the store would otherwise answer
    // with `409`.
    let refused = sipnab::app::vcon_forward::pending(&refused_spool)?;
    assert_eq!(refused.len(), 1, "{refused:?}");
    let (err, code) = forward(&server, &refused_spool)?;
    assert_eq!(code, Some(1), "{err}");
    let record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        refused_spool
            .join("failed")
            .join(format!("{}.error.json", refused[0])),
    )?)?;
    let body: serde_json::Value =
        serde_json::from_str(record["body"].as_str().ok_or("the record has no body")?)?;
    assert!(
        body["type"]
            .as_str()
            .is_some_and(|t| t.ends_with("/problems/bad-signature")),
        "a signature by an untrusted key is refused as bad-signature: {record}"
    );
    assert_eq!(stored(&server, &spool)?, 2, "{names:?}");
    Ok(())
}

/// The store answers `422` to a container that names `0.5.0` and breaks a
/// rule of that version: a Dialog Object with no Session Object. The
/// forwarder files it under `failed`, and the record names the rule.
#[test]
fn a_0_5_0_container_without_a_session_is_refused_with_422() -> Result<(), TestError> {
    let Some(bin) = real_server()? else {
        return Ok(());
    };
    if !validates_by_version(&bin)? {
        test_prereq::check(
            "vcon-server",
            test_prereq::Need::Optional(
                "vcon-server before 0.5.0 checks no version's rules, so it has no 422 to give.",
            ),
            Err::<(), String>(format!("{ENV_VAR} names an older vcon-server")),
        )?;
        return Ok(());
    }
    let server = Server::start(&bin)?;
    let work = tempfile::tempdir()?;
    let spool = work.path().join("spool");
    let name = export(&spool)?;
    let mut broken: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(spool.join(&name))?)?;
    assert_eq!(broken["vcon"], "0.5.0", "{broken}");
    let members = broken
        .as_object_mut()
        .ok_or("the container is not an object")?;
    members.remove("sessions");
    members.remove("events");
    std::fs::write(spool.join(&name), serde_json::to_vec(&broken)?)?;

    let (err, code) = forward(&server, &spool)?;
    assert_eq!(code, Some(1), "{err}");
    assert!(spool.join("failed").join(&name).exists(), "{err}");
    let record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        spool.join("failed").join(format!("{name}.error.json")),
    )?)?;
    assert_eq!(record["status"], 422, "{record}");
    let body: serde_json::Value =
        serde_json::from_str(record["body"].as_str().ok_or("the record has no body")?)?;
    assert_eq!(
        (&body["rule"], &body["draft"], &body["pointer"]),
        (
            &serde_json::json!("4.1.10-session-must"),
            &serde_json::json!("draft-ietf-vcon-vcon-core-05"),
            &serde_json::json!("/sessions")
        ),
        "the answer names the rule, its draft and where: {body}"
    );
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
