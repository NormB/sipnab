// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! sipnab's own HTTPS clients at a real `sipnab fleet serve` that asks for a
//! client certificate: a member's reports and check-ins, and the `fleet`
//! commands that ask a center. Also a member inside its own path sandbox.
//!
//! Until a member could present a certificate, `--tls-client-auth required`
//! shut every member of the center out.
#![cfg(all(unix, feature = "api"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[path = "support/server.rs"]
mod server;

#[path = "support/fleet_center.rs"]
mod fleet_center;

#[path = "support/tls_pki.rs"]
mod tls_pki;

#[path = "support/fake_tfps_ctl.rs"]
mod fake_tfps_ctl;

#[path = "../src/test_prereq.rs"]
mod test_prereq;

use fleet_center::{Center, TestError, store_key_file};
use server::ApiServer;
use tls_pki::{ClientCa, ClientCert, TestPki, Validity};

/// The center's signing key.
const CENTER_KEY: &str = "fleet-cert-e2e-center-key-0123456789abcdef";

/// The members' own REST API key.
const MEMBER_KEY: &str = "fleet-cert-e2e-member-key-0123456789abcdef";

/// How long a step of a real member and a real center may take.
const PATIENCE: Duration = Duration::from_secs(30);

/// A file in `dir` holding `text`, mode 0600.
fn private_file(dir: &Path, name: &str, text: &str) -> Result<PathBuf, TestError> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::write(&path, text)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

/// A token of `scope` for `id`, in a private file.
fn token_file(dir: &Path, id: &str, scope: &str) -> Result<PathBuf, TestError> {
    let token = sipnab::auth::mint(
        CENTER_KEY.as_bytes(),
        id,
        chrono::Utc::now().timestamp() + 3600,
        sipnab::auth::AUDIENCE_FLEET,
        scope,
    );
    private_file(dir, &format!("{id}.token"), &token)
}

/// A center that serves with `pki`, requires a client certificate of `ca`,
/// and takes a token only with the certificate issued to its id.
fn center(dir: &Path, pki: &TestPki, ca: &str, extra: &[&str]) -> Result<Center, TestError> {
    let signing = private_file(dir, "center.signing", CENTER_KEY)?;
    let store = dir.join("center.store");
    let store_key = store_key_file(dir)?;
    let mut args = vec![
        "--listen",
        "127.0.0.1:0",
        "--store",
        store.to_str().ok_or("utf-8")?,
        "--store-key-file",
        store_key.to_str().ok_or("utf-8")?,
        "--signing-key-file",
        signing.to_str().ok_or("utf-8")?,
        "--tls-cert",
        &pki.cert,
        "--tls-key",
        &pki.key,
        "--tls-client-ca",
        ca,
        "--tls-client-auth",
        "required",
        "--tls-bind-token-to-cert",
        "cn",
    ];
    args.extend(extra);
    Center::start(&args)
}

/// A center file for `center`, asked with a reader's token and, when given,
/// `cert`.
fn center_file(
    dir: &Path,
    name: &str,
    center: &Center,
    pki: &TestPki,
    cert: Option<&ClientCert>,
) -> Result<PathBuf, TestError> {
    let token = token_file(dir, "reader", sipnab::auth::SCOPE_INVENTORY)?;
    let mut text = format!(
        "[[host]]\nname = \"center\"\nurl = \"https://{}\"\ntoken_file = {token:?}\nca_file = {:?}\n",
        center.addr, pki.ca_file
    );
    if let Some(cert) = cert {
        text.push_str(&format!(
            "client_cert_file = {:?}\nclient_key_file = {:?}\n",
            cert.cert_file, cert.key_file
        ));
    }
    let path = dir.join(name);
    std::fs::write(&path, text)?;
    Ok(path)
}

/// `sipnab fleet members --center file --json`: its exit code, answer and
/// errors.
fn fleet_members(file: &Path, extra: &[&str]) -> Result<(Option<i32>, String, String), TestError> {
    let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(["fleet", "members", "--json", "--center"])
        .arg(file)
        .args(extra)
        .env("NO_COLOR", "1")
        .output()?;
    Ok((
        out.status.code(),
        String::from_utf8(out.stdout)?,
        String::from_utf8(out.stderr)?,
    ))
}

/// The heartbeats the center took from `member`, asked by the command that
/// `file` names the center and the certificate for.
fn heartbeats(file: &Path, member: &str, extra: &[&str]) -> Result<u64, TestError> {
    let (code, out, err) = fleet_members(file, extra)?;
    if code != Some(0) {
        return Err(format!("fleet members exited {code:?}: {err}").into());
    }
    let answer: serde_json::Value = serde_json::from_str(&out)?;
    Ok(answer["members"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|row| row["member"] == member)
        .and_then(|row| row["verified"]["heartbeats"].as_u64())
        .unwrap_or(0))
}

/// Ask `done` until it says yes or [`PATIENCE`] runs out.
fn wait_until(mut done: impl FnMut() -> Result<bool, TestError>) -> Result<bool, TestError> {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        if done()? {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(false)
}

/// The arguments of a member named `name` that reports to `center` every
/// second and checks in there, presenting `cert` when given.
fn member_args(
    dir: &Path,
    name: &str,
    center: &Center,
    pki: &TestPki,
    cert: Option<(&str, &str)>,
) -> Result<Vec<String>, TestError> {
    let token = token_file(dir, name, sipnab::auth::SCOPE_FLEET_REPORT)?;
    let config = dir.join(format!("{name}.toml"));
    std::fs::write(
        &config,
        format!(
            "[fleet]\nreport_url = \"https://{}\"\nreport_token_file = {token:?}\n\
             report_ca_file = {:?}\nspool_dir = {:?}\nheartbeat_secs = 1\nanswer_asks = true\n",
            center.addr,
            pki.ca_file,
            dir.join(format!("{name}.spool")),
        ),
    )?;
    let mut args: Vec<String> = [
        "--api-signing-key",
        MEMBER_KEY,
        "--node-name",
        name,
        "--config",
    ]
    .map(str::to_string)
    .to_vec();
    args.push(config.to_str().ok_or("utf-8")?.to_string());
    if let Some((cert, key)) = cert {
        args.extend(
            [
                "--fleet-report-client-cert-file",
                cert,
                "--fleet-report-client-key-file",
                key,
            ]
            .map(str::to_string),
        );
    }
    Ok(args)
}

/// A real capture run with `args`.
fn spawn(args: &[String]) -> Result<ApiServer, TestError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    ApiServer::spawn(&args)
}

/// `cert`'s files.
fn files(cert: &ClientCert) -> Option<(&str, &str)> {
    Some((&cert.cert_file, &cert.key_file))
}

/// A center that requires certificates and binds tokens to them takes a
/// member's heartbeats and answers its check-ins and a reader's command, for
/// each kind of key the TLS library signs with.
#[test]
fn a_center_that_requires_certificates_serves_members_and_readers() -> Result<(), TestError> {
    let kinds = [
        ("ecdsa", &rcgen::PKCS_ECDSA_P256_SHA256),
        ("ed25519", &rcgen::PKCS_ED25519),
        ("mldsa65", &rcgen::PKCS_ML_DSA_65),
    ];
    for (kind, alg) in kinds {
        let dir = tempfile::tempdir()?;
        let pki = tls_pki::test_pki("cert-center")?;
        let ca = tls_pki::client_ca_with(kind, alg)?;
        let c = center(dir.path(), &pki, &ca.ca_file, &[])?;
        let reader = ca.issue("reader", Validity::Current)?;
        let file = center_file(dir.path(), "center.toml", &c, &pki, Some(&reader))?;
        let own = ca.issue("edge-a", Validity::Current)?;
        let m = spawn(&member_args(dir.path(), "edge-a", &c, &pki, files(&own))?)?;
        assert!(
            wait_until(|| Ok(heartbeats(&file, "edge-a", &[])? >= 3))?,
            "{kind}: the heartbeats reach the center"
        );
        assert!(
            m.wait_for_log("the check-in for asks failed", Duration::from_millis(500))
                .is_none(),
            "{kind}: the check-in presents the certificate too"
        );
    }
    Ok(())
}

/// The same under `--tls-profile cnsa2`, with ML-DSA-87 throughout.
#[test]
fn a_cnsa2_center_serves_an_mldsa87_member() -> Result<(), TestError> {
    const PROFILE: [&str; 2] = ["--tls-profile", "cnsa2"];
    let dir = tempfile::tempdir()?;
    let pki = tls_pki::mldsa87_pki("cert-cnsa2")?;
    let ca = tls_pki::client_ca_with("cnsa2", &rcgen::PKCS_ML_DSA_87)?;
    let c = center(dir.path(), &pki, &ca.ca_file, &PROFILE)?;
    let reader = ca.issue("reader", Validity::Current)?;
    let file = center_file(dir.path(), "center.toml", &c, &pki, Some(&reader))?;
    let own = ca.issue("edge-q", Validity::Current)?;
    let mut args = member_args(dir.path(), "edge-q", &c, &pki, files(&own))?;
    args.extend(PROFILE.map(str::to_string));
    let _m = spawn(&args)?;
    assert!(
        wait_until(|| Ok(heartbeats(&file, "edge-q", &PROFILE)? >= 2))?,
        "the heartbeats reach the center"
    );
    Ok(())
}

/// What a member logs when the center refuses `cert`, until a line with
/// `want` comes; its heartbeats wait in the spool meanwhile.
fn refused_with(
    (dir, pki, c): (&Path, &TestPki, &Center),
    name: &str,
    cert: Option<&ClientCert>,
    want: &str,
) -> Result<(), TestError> {
    let m = spawn(&member_args(dir, name, c, pki, cert.and_then(files))?)?;
    assert!(
        m.wait_for_log(want, PATIENCE).is_some(),
        "{name}: the log never says {want:?}"
    );
    // The check-in may be refused before the first heartbeat is written.
    let spool = dir.join(format!("{name}.spool"));
    assert!(
        wait_until(|| Ok(!sipnab::app::spool::pending(&spool)?.is_empty()))?,
        "{name}: the heartbeats wait"
    );
    Ok(())
}

/// Each way a certificate is wrong is said by the member, in words that name
/// the setting or the cure, and the capture goes on.
#[test]
fn a_member_says_why_the_center_refused_its_certificate() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pki = tls_pki::test_pki("cert-refused")?;
    let ca = tls_pki::client_ca("cert-refused")?;
    let c = center(dir.path(), &pki, &ca.ca_file, &[])?;
    let at = (dir.path(), &pki, &c);
    refused_with(
        at,
        "no-cert",
        None,
        "the server requires a client certificate; name one with --fleet-report-client-cert-file",
    )?;
    let expired = ca.issue("expired", Validity::Expired)?;
    refused_with(at, "expired", Some(&expired), "until 2021-01-01T00:00:00Z")?;
    let other_ca = tls_pki::client_ca("stranger")?;
    let stranger = other_ca.issue("stranger", Validity::Current)?;
    refused_with(at, "stranger", Some(&stranger), "no CA the server accepts")?;
    let server_only = ca.issue_server_only("server-only")?;
    refused_with(at, "server-only", Some(&server_only), "clientAuth")?;
    // Another member's certificate opens the connection; the token is then
    // refused on it.
    let others = ca.issue("edge-b", Validity::Current)?;
    refused_with(
        at,
        "edge-c",
        Some(&others),
        "use the certificate issued to it",
    )?;
    Ok(())
}

/// A pair that cannot be used stops the run before it captures, as a CA file
/// that cannot be read does: a key of another certificate, and a key every
/// user can read.
#[test]
fn a_pair_that_cannot_be_used_stops_the_run() -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir()?;
    let ca = tls_pki::client_ca("cert-bad-pair")?;
    let one = ca.issue("one", Validity::Current)?;
    let two = ca.issue("two", Validity::Current)?;
    let token = private_file(dir.path(), "m.token", "s2.x.y")?;
    let run = |cert: &str, key: &str| -> Result<(Option<i32>, String), TestError> {
        let pcap = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sip_call.pcap");
        let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(["-N", "-q", "-I", pcap, "--no-config"])
            .args(["--fleet-report-url", "https://192.0.2.10:8444"])
            .arg("--fleet-report-token-file")
            .arg(&token)
            .arg("--fleet-spool-dir")
            .arg(dir.path().join("spool"))
            .args(["--fleet-report-ca-file", &ca.ca_file])
            .args(["--fleet-report-client-cert-file", cert])
            .args(["--fleet-report-client-key-file", key])
            .env("NO_COLOR", "1")
            .output()?;
        Ok((out.status.code(), String::from_utf8(out.stderr)?))
    };
    let (code, err) = run(&one.cert_file, &two.key_file)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("the key is not the certificate's"), "{err}");
    std::fs::set_permissions(&one.key_file, std::fs::Permissions::from_mode(0o644))?;
    let (code, err) = run(&one.cert_file, &one.key_file)?;
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("--fleet-report-client-key-file") && err.contains("(mode 0644)"),
        "{err}"
    );
    Ok(())
}

/// Put `from`'s certificate and key in the place of the files `cert` and
/// `key`, each by a rename, as a renewal does.
fn renew(cert: &Path, key: &Path, from: &ClientCert) -> std::io::Result<()> {
    for (to, from) in [(cert, &from.cert_file), (key, &from.key_file)] {
        let staged = to.with_extension("new");
        std::fs::copy(from, &staged)?;
        std::fs::rename(&staged, to)?;
    }
    Ok(())
}

/// A renewed certificate is used without a restart, on a new connection:
/// a member that reports stops when an expired pair takes the place of its
/// own, and reports again once a good pair does.
#[test]
fn a_renewed_certificate_is_used_without_a_restart() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pki = tls_pki::test_pki("cert-renewed")?;
    let ca = tls_pki::client_ca("cert-renewed")?;
    let c = center(dir.path(), &pki, &ca.ca_file, &[])?;
    let reader = ca.issue("reader", Validity::Current)?;
    let file = center_file(dir.path(), "center.toml", &c, &pki, Some(&reader))?;
    let (cert, key) = (dir.path().join("m.pem"), dir.path().join("m.key"));
    renew(&cert, &key, &ca.issue("edge-r", Validity::Current)?)?;
    let m = spawn(&member_args(
        dir.path(),
        "edge-r",
        &c,
        &pki,
        Some((cert.to_str().ok_or("utf-8")?, key.to_str().ok_or("utf-8")?)),
    )?)?;
    assert!(
        wait_until(|| Ok(heartbeats(&file, "edge-r", &[])? >= 1))?,
        "the first certificate is taken"
    );
    renew(&cert, &key, &ca.issue("edge-r", Validity::Expired)?)?;
    assert!(
        m.wait_for_log("the server refused the client certificate", PATIENCE)
            .is_some(),
        "the connection opened with the first certificate is not used again"
    );
    let frozen = heartbeats(&file, "edge-r", &[])?;
    renew(&cert, &key, &ca.issue("edge-r", Validity::Current)?)?;
    assert!(
        wait_until(|| Ok(heartbeats(&file, "edge-r", &[])? > frozen))?,
        "the renewed certificate is taken, with no restart"
    );
    Ok(())
}

/// `sipnab fleet` says what the center refused, naming the center file's
/// keys, and exits as for a center it cannot reach.
#[test]
fn a_fleet_command_says_why_the_center_refused_it() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let pki = tls_pki::test_pki("cert-command")?;
    let ca = tls_pki::client_ca("cert-command")?;
    let c = center(dir.path(), &pki, &ca.ca_file, &[])?;
    let bare = center_file(dir.path(), "bare.toml", &c, &pki, None)?;
    let (code, _, err) = fleet_members(&bare, &[])?;
    assert_ne!(code, Some(0), "{err}");
    assert!(
        err.contains("name one with client_cert_file and its key with client_key_file"),
        "{err}"
    );
    let expired = ca.issue("reader", Validity::Expired)?;
    let late = center_file(dir.path(), "late.toml", &c, &pki, Some(&expired))?;
    let (code, _, err) = fleet_members(&late, &[])?;
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("until 2021-01-01T00:00:00Z"), "{err}");
    Ok(())
}

/// Whether this kernel has Landlock: the sandbox tests are skipped without
/// it, with a counted notice, and fail where `SIPNAB_REQUIRE_PREREQS` names
/// `landlock` (CI on Linux).
fn landlock_or_skip() -> bool {
    test_prereq::present(
        "landlock",
        test_prereq::Need::Optional(
            "Landlock exists on Linux 5.13 and later only; CI's Linux runners have it.",
        ),
        sipnab::sandbox::kernel_abi()
            .map(|_| ())
            .map_err(|e| format!("this kernel has no Landlock: {e:?}")),
    )
}

/// Inside its path sandbox a member writes its spool, takes a renewed
/// certificate into use, and sets a delivery the center refuses for good
/// aside in `failed/`. The spool directory does not exist before the run.
#[test]
fn a_member_reports_inside_its_path_sandbox() -> Result<(), TestError> {
    if !landlock_or_skip() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let pki = tls_pki::test_pki("cert-sandbox")?;
    let ca: ClientCa = tls_pki::client_ca("cert-sandbox")?;
    let c = center(dir.path(), &pki, &ca.ca_file, &[])?;
    let reader = ca.issue("reader", Validity::Current)?;
    let file = center_file(dir.path(), "center.toml", &c, &pki, Some(&reader))?;
    let certs = dir.path().join("certs");
    std::fs::create_dir(&certs)?;
    let (cert, key) = (certs.join("m.pem"), certs.join("m.key"));
    renew(&cert, &key, &ca.issue("edge-s", Validity::Expired)?)?;
    let mut args = member_args(
        dir.path(),
        "edge-s",
        &c,
        &pki,
        Some((cert.to_str().ok_or("utf-8")?, key.to_str().ok_or("utf-8")?)),
    )?;
    args.extend(["--sandbox", "required"].map(str::to_string));
    let spool = dir.path().join("edge-s.spool");
    assert!(!spool.exists(), "the run creates its spool");
    let m = spawn(&args)?;
    assert!(
        m.startup_log.contains("path sandbox ENFORCED"),
        "{}",
        m.startup_log
    );
    assert!(
        wait_until(|| Ok(
            sipnab::app::spool::pending(&spool).is_ok_and(|waiting| !waiting.is_empty())
        ))?,
        "heartbeats are written to the spool"
    );
    renew(&cert, &key, &ca.issue("edge-s", Validity::Current)?)?;
    assert!(
        wait_until(|| Ok(heartbeats(&file, "edge-s", &[])? >= 2))?,
        "the renewed certificate is read, and the heartbeats delivered"
    );
    // A file the center refuses for good is moved to another directory.
    let bad = spool.join("00000000000000000000.json");
    std::fs::write(&bad, "not a heartbeat\n")?;
    assert!(
        wait_until(|| Ok(!bad.exists()))?,
        "the refused file does not wait in the spool"
    );
    assert_eq!(
        sipnab::app::spool::pending(&spool.join("failed"))?.len(),
        1,
        "it is in failed/"
    );
    let inventory: serde_json::Value = serde_json::from_str(&fleet_members(&file, &[])?.1)?;
    assert!(
        inventory["members"][0]["self_reported"]["inventory"]["binary"]["sha256"].is_string(),
        "the member still knows its own binary: {inventory}"
    );
    Ok(())
}

/// Inside its path sandbox a run with an action enabled opens its journal,
/// in a directory that does not exist before the run, and records the
/// action it is asked for. The action's own program cannot start there, and
/// the run says so at its start.
#[test]
fn the_actions_journal_is_written_inside_the_path_sandbox() -> Result<(), TestError> {
    if !landlock_or_skip() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("journal");
    let tfps = fake_tfps_ctl::Fake::new()?;
    let srv = ApiServer::spawn(&[
        "--api-signing-key",
        MEMBER_KEY,
        "--no-config",
        "--allow-action",
        "tfps:rest",
        "--tfps-ctl",
        &tfps.path(),
        "--journal-dir",
        journal.to_str().ok_or("utf-8")?,
        "--sandbox",
        "required",
    ])?;
    assert!(
        srv.startup_log.contains("path sandbox ENFORCED")
            && srv
                .startup_log
                .contains("these cannot run: --allow-action (tfps_ctl)"),
        "{}",
        srv.startup_log
    );
    let token = sipnab::auth::mint(
        MEMBER_KEY.as_bytes(),
        "operator",
        chrono::Utc::now().timestamp() + 3600,
        sipnab::auth::AUDIENCE_API,
        sipnab::auth::SCOPE_ACTIONS,
    );
    let answer = srv.post_json_bearer("/v1/tfps/ban", r#"{"ip":"198.51.100.20"}"#, &token)?;
    assert_ne!(answer.status, 200, "TFPS cannot be asked: {}", answer.body);
    let written = std::fs::read_to_string(journal.join("journal-000001.jsonl"))?;
    assert!(
        written.contains("198.51.100.20"),
        "the action asked for is in the journal: {written}\nthe answer: {}",
        answer.body
    );
    Ok(())
}

/// The guide the test below runs.
const GUIDE: &str = include_str!("../docs/mtls.md");

/// The fenced block of `language` that is the `nth` under the heading that
/// starts with `heading`, up to the next heading of the guide.
fn guide_block(heading: &str, language: &str, nth: usize) -> Result<String, TestError> {
    let section = GUIDE
        .split_once(&format!("\n### {heading}\n"))
        .ok_or_else(|| format!("docs/mtls.md has no section {heading:?}"))?
        .1;
    let section = section.split("\n### ").next().unwrap_or(section);
    section
        .split(&format!("```{language}\n"))
        .nth(nth + 1)
        .and_then(|rest| rest.split("\n```").next())
        .map(str::to_string)
        .ok_or_else(|| format!("{heading:?} has no {language} block {nth}").into())
}

/// The CA section's command, under the names the guide gives the members' CA.
fn guide_ca_command() -> Result<String, TestError> {
    let section = GUIDE
        .split_once("\n## Make a CA for client certificates\n")
        .ok_or("docs/mtls.md makes no CA")?
        .1;
    let command = section
        .split("```bash\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .ok_or("the CA section has a command")?;
    Ok(command.replace("clients-ca", "members-ca"))
}

/// Run `script` in `dir` as a reader pastes it, with this build's sipnab
/// first on `PATH`; its output, or an error with what it printed.
fn paste(dir: &Path, script: &str) -> Result<String, TestError> {
    let bin = Path::new(env!("CARGO_BIN_EXE_sipnab"))
        .parent()
        .ok_or("the build's directory")?;
    let path = std::env::join_paths(std::iter::once(bin.to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))?;
    let out = Command::new("bash")
        .args(["-euc", script])
        .current_dir(dir)
        .env("PATH", path)
        .env("NO_COLOR", "1")
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{script}\nexited {}: {text}{err}", out.status).into());
    }
    Ok(text)
}

/// The words of a one-command block, without its line continuations.
fn words(block: &str) -> Vec<String> {
    block
        .replace("\\\n", " ")
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

/// The guide "Give sipnab's own clients a certificate", run as it stands:
/// every command, configuration file and hosts file of it comes from the
/// page. Only the paths (`/etc/sipnab`, `/var/lib/sipnab`), the center's
/// address and the capture source are this test's.
#[test]
fn the_guides_commands_give_a_member_its_certificate() -> Result<(), TestError> {
    if !test_prereq::present(
        "openssl",
        test_prereq::Need::Optional("the openssl command issues the guide's certificates."),
        Command::new("openssl")
            .arg("version")
            .output()
            .map(|_| ())
            .map_err(|e| format!("openssl: {e}")),
    ) {
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let (etc, var) = (root.path().join("etc"), root.path().join("var"));
    std::fs::create_dir_all(etc.join("fleet"))?;
    std::fs::create_dir(&var)?;
    let here = |text: &str| -> String {
        text.replace("/etc/sipnab", &etc.to_string_lossy())
            .replace("/var/lib/sipnab", &var.to_string_lossy())
    };
    // What the guide says is there already: the center's certificate, its CA
    // and its two keys.
    let pki = tls_pki::test_pki("guide")?;
    for (from, to) in [
        (&pki.cert, "center.crt"),
        (&pki.key, "center.key"),
        (&pki.ca_file, "fleet/internal-ca.pem"),
    ] {
        std::fs::copy(from, etc.join(to))?;
    }
    private_file(&etc, "center.signing", CENTER_KEY)?;
    store_key_file(&etc)?;

    paste(&etc, &guide_ca_command()?)?;
    let fleet = etc.join("fleet");
    for name in ["members-ca.pem", "members-ca.key"] {
        std::fs::copy(etc.join(name), fleet.join(name))?;
    }
    paste(&fleet, &guide_block("Issue the certificates", "bash", 0)?)?;

    let serve = here(&guide_block("Start the center", "bash", 0)?)
        .replace("192.0.2.10:8444", "127.0.0.1:0");
    let serve = words(&serve);
    assert_eq!(serve[..3], ["sipnab", "fleet", "serve"], "{serve:?}");
    let args: Vec<&str> = serve[3..].iter().map(String::as_str).collect();
    let c = Center::start(&args)?;
    let at = |text: &str| here(text).replace("192.0.2.10:8444", &c.addr);

    paste(
        &fleet,
        &at(&guide_block("Configure the member", "bash", 0)?),
    )?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        let token = fleet.join("edge-a.report.token");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::write(
        fleet.join("member.toml"),
        at(&guide_block("Configure the member", "toml", 0)?),
    )?;
    let capture = words(&at(&guide_block("Configure the member", "bash", 1)?));
    assert_eq!(capture[..4], ["sipnab", "-N", "-d", "eth0"], "{capture:?}");
    let mut member = capture[4..].to_vec();
    member.extend(["--api-signing-key", MEMBER_KEY].map(str::to_string));
    let _m = spawn(&member)?;

    let check = "Check that the center takes the member";
    paste(&fleet, &at(&guide_block(check, "bash", 0)?))?;
    std::fs::write(
        fleet.join("center.toml"),
        at(&guide_block(check, "toml", 0)?),
    )?;
    let list = at(&guide_block(check, "bash", 1)?);
    let mut last = String::new();
    let listed = wait_until(|| {
        last = paste(&fleet, &list)?;
        Ok(last.contains("edge-a"))
    })?;
    assert!(listed, "the member is in the table: {last}");
    Ok(())
}

include!("support/child_lifetime.rs");
