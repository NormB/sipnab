// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What sipnab could not read never counts as read.
//!
//! The captures under `tests/fixtures/tls_unread/` each hold one INVITE and its
//! 180 over TLS; `generate.py` there writes them with OpenSSL. The runs below
//! differ in what sipnab is given to read them with, and every surface that
//! says how much of the input an answer covers has to say so.
#![cfg(feature = "tls")]

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/run.rs"]
mod run;
#[path = "support/secret_file.rs"]
mod secret_file;

use std::path::{Path, PathBuf};

use serde_json::Value;

type TestError = Box<dyn std::error::Error>;

/// Bytes of a classic pcap file header and of one record header.
const PCAP_HEADERS: (usize, usize) = (24, 16);

/// A file under `tests/fixtures/tls_unread/`.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls_unread")
        .join(name)
}

/// A private copy of the secrets file `from`: sipnab refuses one that others
/// can read, and a checkout has the umask's mode.
fn secret(dir: &Path, from: &Path) -> Result<String, TestError> {
    let to = dir.join(from.file_name().ok_or("a file name")?);
    secret_file::write(&to, std::fs::read(from)?)?;
    Ok(to.display().to_string())
}

/// Write a copy of the capture `name` without the frames at `dropped`.
fn without_frames(dir: &Path, name: &str, dropped: &[usize]) -> Result<String, TestError> {
    let whole = std::fs::read(fixture(name))?;
    let (file_header, record_header) = PCAP_HEADERS;
    let mut out = whole[..file_header].to_vec();
    let mut rest = &whole[file_header..];
    let mut index = 0;
    while !rest.is_empty() {
        let captured = u32::from_le_bytes(rest[8..12].try_into()?) as usize;
        let (record, after) = rest.split_at(record_header + captured);
        if !dropped.contains(&index) {
            out.extend_from_slice(record);
        }
        rest = after;
        index += 1;
    }
    let to = dir.join("cut.pcap");
    std::fs::write(&to, out)?;
    Ok(to.display().to_string())
}

/// What one run printed and how it ended.
struct Ran {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

/// Run `sipnab -N -I <capture>` with `args`.
fn run(capture: &str, args: &[&str]) -> Result<Ran, TestError> {
    let args = [&["-N", "-I", capture][..], args].concat();
    let (stdout, stderr, code) = run::run(&args, Some("info"))?;
    Ok(Ran {
        stdout,
        stderr,
        code,
    })
}

/// The capture `name`, as an argument.
fn capture(name: &str) -> String {
    fixture(name).display().to_string()
}

/// The `kind` of every finding of a `--json-analyze` object.
fn kinds(analysis: &Value) -> Vec<&str> {
    analysis["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["kind"].as_str())
        .collect()
}

/// A capture of TLS alone, with no key: no surface calls it clean, complete or
/// read, with `-q` or without, and the run exits 1 because it answers nothing.
#[test]
fn encrypted_sip_without_a_key_is_unread_input() -> Result<(), TestError> {
    let tls = capture("tls13_gcm.pcap");
    for quiet in [&[][..], &["-q"][..]] {
        for cores in ["1", "2"] {
            let args = [&["--analyze", "--cores", cores][..], quiet].concat();
            let ran = run(&tls, &args)?;
            assert!(!ran.stdout.contains("No problems found"), "{}", ran.stdout);
            assert!(
                ran.stdout.contains("THIS ANALYSIS IS INCOMPLETE")
                    && ran.stdout.contains("[BLIND] TLS records not decrypted"),
                "--cores {cores} {quiet:?}: {}",
                ran.stdout
            );
            assert_eq!(ran.code, Some(1), "{}", ran.stderr);
            assert!(
                ran.stderr
                    .contains("Run incomplete: no SIP and no RTP was read"),
                "the reason for exit 1 is on stderr: {}",
                ran.stderr
            );
        }
    }

    let json = run(&tls, &["-q", "--json-analyze"])?;
    let analysis: Value = serde_json::from_str(&json.stdout)?;
    assert_eq!(analysis["complete"], false, "{analysis}");
    assert_eq!(kinds(&analysis), ["undecrypted_tls"], "{analysis}");

    let dialogs = run(&tls, &["-q", "--json-dialogs"])?;
    let trailer: Value = serde_json::from_str(&dialogs.stdout)?;
    let run_record = &trailer["sipnab_run"];
    assert_eq!(run_record["input_complete"], false, "{trailer}");
    assert!(
        run_record["unread"]["tls_records"].as_u64() > Some(0),
        "{trailer}"
    );

    let report = run(&tls, &["-q", "--report"])?;
    assert!(
        report.stdout.contains("INCOMPLETE RUN"),
        "{}",
        report.stdout
    );
    Ok(())
}

/// A TLS 1.3 connection read in full leaves its encrypted handshake unopened,
/// and none of that is unread input: no finding, no notice, exit 0.
#[test]
fn a_fully_decrypted_connection_is_complete() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let keylog = secret(dir.path(), &fixture("tls13_gcm.keylog"))?;
    for watch in [&[][..], &["--keylog-watch"][..]] {
        let args = [
            &["--keylog", &keylog, "--json-analyze", "--no-cli-print"][..],
            watch,
        ]
        .concat();
        let ran = run(&capture("tls13_gcm.pcap"), &args)?;
        let analysis: Value = serde_json::from_str(&ran.stdout)?;
        assert_eq!(analysis["dialogs_examined"], 1, "{}", ran.stderr);
        assert_eq!(analysis["complete"], true, "{analysis}");
        assert_eq!(ran.code, Some(0), "{}", ran.stderr);
        assert!(!ran.stderr.contains("still waiting"), "{}", ran.stderr);
        assert!(!ran.stderr.contains("INCOMPLETE"), "{}", ran.stderr);
        assert!(!ran.stderr.contains("Keylog watch"), "{}", ran.stderr);
    }
    Ok(())
}

/// Without the two hello flights the client's Finished fails first. The INVITE
/// behind it is record 0 and still opens, and the flights that are missing
/// from the capture are named as missing.
#[test]
fn a_tls13_capture_without_its_hellos_keeps_the_first_message() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let keylog = secret(dir.path(), &fixture("tls13_gcm.keylog"))?;
    let cut = without_frames(dir.path(), "tls13_gcm.pcap", &[3, 4])?;
    let ran = run(&cut, &["-q", "--keylog", &keylog])?;
    assert!(ran.stdout.contains("INVITE TLS"), "{}", ran.stdout);
    assert!(ran.stdout.contains("180 Ringing TLS"), "{}", ran.stdout);

    let ran = run(
        &cut,
        &[
            "-q",
            "--keylog",
            &keylog,
            "--json-analyze",
            "--no-cli-print",
        ],
    )?;
    let analysis: Value = serde_json::from_str(&ran.stdout)?;
    assert_eq!(analysis["complete"], false, "{analysis}");
    assert_eq!(kinds(&analysis), ["capture_loss"], "{analysis}");
    Ok(())
}

/// `--tls-key` reads a connection that negotiated Extended Master Secret, the
/// OpenSSL 3 default, under both hashes the suites use.
#[test]
fn a_private_key_reads_an_extended_master_secret_connection() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let key = secret(
        dir.path(),
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls_rsa/key.pem"),
    )?;
    for name in ["tls12_rsa_ems.pcap", "tls12_rsa_ems_sha384.pcap"] {
        let ran = run(&capture(name), &["--tls-key", &key])?;
        assert!(ran.stdout.contains("INVITE TLS"), "{name}: {}", ran.stderr);
        assert!(
            ran.stdout.contains("180 Ringing TLS"),
            "{name}: {}",
            ran.stderr
        );
        assert_eq!(ran.code, Some(0), "{name}");
    }
    Ok(())
}

/// A suite sipnab does not decrypt is named, with its own remedy: no advice to
/// restart the connection, and no session logged under a suite the capture
/// does not use.
#[test]
fn a_suite_sipnab_does_not_decrypt_is_named() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    for (name, suite) in [
        ("tls13_chacha20", "TLS_CHACHA20_POLY1305_SHA256, 0x1303"),
        ("tls12_rsa_cbc", "TLS_RSA_WITH_AES_128_CBC_SHA, 0x002F"),
    ] {
        let keylog = secret(dir.path(), &fixture(&format!("{name}.keylog")))?;
        let ran = run(&capture(&format!("{name}.pcap")), &["--keylog", &keylog])?;
        assert!(
            ran.stderr.contains("does not decrypt their cipher suite")
                && ran.stderr.contains(suite),
            "{name}: {}",
            ran.stderr
        );
        assert!(
            !ran.stderr.contains("Restart the connection"),
            "{name}: {}",
            ran.stderr
        );
        assert!(
            !ran.stderr.contains("AES_128_GCM_SHA256]"),
            "{name}: {}",
            ran.stderr
        );
        assert_eq!(ran.code, Some(1), "{name}: nothing in the file was read");
    }
    Ok(())
}

/// A capture of raw IP is read under each number a file can name it by, with a
/// capture filter and without one: 101 is what tcpdump writes for a tun or
/// WireGuard interface, and only the filtered read, through libpcap, took it.
#[test]
fn raw_ip_is_read_under_every_number_a_file_gives_it() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let sip = b"OPTIONS sip:bob@example.com SIP/2.0\r\n\
        Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKraw\r\n\
        From: <sip:alice@example.com>;tag=1\r\nTo: <sip:bob@example.com>\r\n\
        Call-ID: raw@example.com\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    let frame = pcap_build::udp_frame([192, 0, 2, 1], [192, 0, 2, 2], 5060, 5060, sip);
    let packet = pcap_build::strip_ethernet(&frame);
    for number in [12, 101] {
        let path = dir.path().join(format!("raw-{number}.pcap"));
        pcap_build::write_pcap_with_linktype(&path, std::slice::from_ref(&packet), number)?;
        let path = path.display().to_string();
        for filter in [&[][..], &["udp port 5060"][..]] {
            let ran = run(&path, &[&["-q"][..], filter].concat())?;
            assert!(
                ran.stdout.contains("OPTIONS"),
                "link type {number}, filter {filter:?}: {}",
                ran.stderr
            );
        }
    }
    Ok(())
}
