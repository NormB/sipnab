// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! No identity leaves through any output of `--redact`, on the shipped binary.
//!
//! A made-up call has a marker in every header the redactor knows, in headers
//! it does not know, in every part of its bodies and in the name of its
//! capture file. Every way to write a redacted vCon is run in both syntaxes,
//! and no file, no file name and nothing on stdout or stderr may hold a marker, plain
//! or encoded. The unit tests beside `src/output/redact.rs` try every place of
//! every grammar; this one shows that every output goes through them.
#![cfg(all(feature = "native", feature = "vcon"))]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

#[path = "support/pcap_build.rs"]
mod pcap_build;

type TestError = Box<dyn std::error::Error>;

/// A name, numbers of several lengths, two addresses and a host, all made up.
/// [`NUMBER`] fits in 32 bits, as a sequence number and an SSRC do.
const MARKERS: &[&str] = &[
    "zyxomatic",
    "15550123477",
    "15550123488",
    "4155550123",
    "5550123",
    "202-555-010-6",
    "203.0.113.77",
    "198.51.100.88",
    "zyx-pbx.example.com",
];

const NUMBER: u32 = 4_155_550_123;
const CALLER: [u8; 4] = [203, 0, 113, 77];
const CALLEE: [u8; 4] = [198, 51, 100, 88];
const CALL: &str = "zyxomatic-15550123477@203.0.113.77";
const FAILED: &str = "failed-zyxomatic@zyx-pbx.example.com";
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vcon-jose");

/// Headers a message has once, that [`message`] writes itself.
const SINGLE: &[&str] = &[
    "Call-ID",
    "CSeq",
    "From",
    "To",
    "Content-Length",
    "Content-Type",
    "Require",
    "Session-ID",
    "Refer-To",
];

/// A SIP message of the call `call_id`, with `extra` headers and `body`.
fn message(first: &str, call_id: &str, cseq: &str, extra: &[String], body: &str) -> Vec<u8> {
    let mut out = format!(
        "{first}\r\n\
         Via: SIP/2.0/UDP 203.0.113.77:5060;branch=z9hG4bK-zyxomatic-{};rport\r\n\
         From: \"Zyxomatic\" <sip:+15550123477@zyx-pbx.example.com;x-line=zyxomatic>;tag=zyxomatic-a\r\n\
         To: <sip:+15550123488@198.51.100.88;isub=zyxomatic>{}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq}\r\n\
         Session-ID: 7a79786f6d617469637a79786f6d6174;remote=00000000000000000000000000000000\r\n",
        cseq.replace(' ', "-"),
        if cseq == "1 INVITE" && first.starts_with("INVITE") {
            ""
        } else {
            ";tag=zyxomatic-b"
        },
    );
    for header in extra {
        let _ = write!(out, "{header}\r\n");
    }
    let _ = write!(out, "Content-Length: {}\r\n\r\n{body}", body.len());
    out.into_bytes()
}

/// Each header sipnab knows and some it does not, with `value`.
fn headers(value: &str) -> Vec<String> {
    sipnab::output::redact::header_names()
        .into_iter()
        .filter(|name| !SINGLE.contains(name))
        .chain([
            "X-Customer",
            "X-Queue",
            "X-Campaign",
            "X-Interaction",
            "X-Zyxomatic",
            "Qv7-Unheard-Of",
        ])
        .map(|name| format!("{name}: {value}"))
        .collect()
}

/// The frames of the capture: a call that ends, and one that fails.
fn frames() -> Vec<Vec<u8>> {
    let request = |payload: Vec<u8>| pcap_build::udp_frame(CALLER, CALLEE, 5060, 5060, &payload);
    let answer = |payload: Vec<u8>| pcap_build::udp_frame(CALLEE, CALLER, 5060, 5060, &payload);
    let sdp = "v=0\r\no=zyxomatic 15550123477 15550123477 IN IP4 203.0.113.77\r\n\
               s=Zyxomatic calling\r\ni=Zyxomatic line\r\nu=http://zyx-pbx.example.com/\r\n\
               e=zyxomatic@example.com\r\np=+1 15550123477\r\nc=IN IP4 203.0.113.77\r\nt=0 0\r\n\
               m=audio 40000 RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
               a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:enl4b21hdGljenl4b21hdGljenl4b21hdGljenl4b21h\r\n\
               a=ice-pwd:zyxomaticzyxomaticzyxo\r\n\
               a=candidate:1 1 UDP 2130706431 203.0.113.77 40000 typ host\r\n\
               a=ssrc:4155550123 cname:zyxomatic@zyx-pbx.example.com\r\na=label:zyxomatic\r\n\
               a=fmtp:0 202-555-010-6\r\n\
               a=zyxomatic:15550123477\r\n";
    let passport = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"passport","ppt":"shaken","x5u":"https://zyx-pbx.example.com/c.pem"}"#),
        URL_SAFE_NO_PAD.encode(r#"{"attest":"A","dest":{"tn":["15550123488"]},"iat":1700000000,"orig":{"tn":"15550123477"},"origid":"zyxomatic"}"#),
        URL_SAFE_NO_PAD.encode("zyxomatic signature"),
    );
    let sip_type = |kind: &str| format!("Content-Type: {kind}");
    let mut first = headers(
        "\"Zyxomatic\" <sip:+15550123477@203.0.113.77;zyxomatic=1>;zyxomatic=15550123477;rport=5550123;reason=zyxomatic",
    );
    first.push(sip_type("application/sdp"));
    first.push(format!(
        "Identity: {passport};info=<https://zyx-pbx.example.com/c.pem>;alg=ES256;ppt=shaken"
    ));
    first.push("P-Asserted-Identity: <tel:+15550123477;verstat=TN-Validation-Passed>".to_owned());
    let mut second = headers("zyxomatic at zyx-pbx.example.com (203.0.113.77), call 15550123477");
    second.push(sip_type("multipart/mixed;boundary=zyxomatic"));
    second.push("Require: siprec".to_owned());
    let parts = [
        ("application/sdp", sdp),
        (
            "application/pidf+xml",
            "<presence entity=\"sip:zyxomatic@example.com\"><pos>52.5 13.4</pos></presence>",
        ),
        (
            "text/vcard",
            "BEGIN:VCARD\r\nFN:Zyxomatic\r\nTEL:+15550123477\r\nEND:VCARD",
        ),
        (
            "application/rs-metadata+xml",
            "<recording xmlns=\"urn:ietf:params:xml:ns:recording:1\">\
             <participant participant_id=\"zyxomatic-p\"><nameID aor=\"sip:zyxomatic@zyx-pbx.example.com\">\
             <name>Zyxomatic</name></nameID></participant>\
             <stream stream_id=\"zyxomatic-s\"><label>zyxomatic</label></stream>\
             <participantstreamassoc participant_id=\"zyxomatic-p\"><send>zyxomatic-s</send>\
             </participantstreamassoc></recording>",
        ),
        (
            "application/isup;version=zyxomatic",
            "\u{1}\u{2}15550123477",
        ),
    ];
    let mut multipart = String::new();
    for (kind, body) in parts {
        let _ = write!(
            multipart,
            "--zyxomatic\r\nContent-Type: {kind}\r\nContent-ID: <zyxomatic@example.com>\r\n\r\n{body}\r\n"
        );
    }
    multipart.push_str("--zyxomatic--\r\n");
    let target = "sip:+15550123488@198.51.100.88;zyxomatic=1";
    let failed = format!("{NUMBER} INVITE");
    let mut out = vec![
        request(message(
            &format!("INVITE {target} SIP/2.0"),
            CALL,
            "1 INVITE",
            &first,
            sdp,
        )),
        answer(message(
            "SIP/2.0 183 Zyxomatic is walking",
            CALL,
            "1 INVITE",
            &[],
            "",
        )),
        answer(message(
            "SIP/2.0 200 OK",
            CALL,
            "1 INVITE",
            &[
                "Contact: <sip:zyxomatic@198.51.100.88>".to_owned(),
                sip_type("application/sdp"),
            ],
            sdp,
        )),
        request(message(&format!("ACK {target} SIP/2.0"), CALL, "1 ACK", &[], "")),
        request(message(
            &format!("INVITE {target} SIP/2.0"),
            CALL,
            "2 INVITE",
            &second,
            &multipart,
        )),
        request(message(
            &format!("INFO {target} SIP/2.0"),
            CALL,
            "3 INFO",
            &[sip_type("application/dtmf-relay")],
            "Signal=5\r\nDuration=160\r\n",
        )),
        request(message(
            &format!("MESSAGE {target} SIP/2.0"),
            CALL,
            "4 MESSAGE",
            &[sip_type("text/plain")],
            "zyxomatic said 15550123477",
        )),
        request(message(
            &format!("REFER {target} SIP/2.0"),
            CALL,
            "5 REFER",
            &[
                "Refer-To: <sip:zyxomatic@zyx-pbx.example.com?Replaces=zyxomatic%40203.0.113.77%3Bto-tag%3Dzyxomatic>"
                    .to_owned(),
            ],
            "",
        )),
        request(message(
            &format!("ZYXOMATIC {target} SIP/2.0"),
            CALL,
            "6 ZYXOMATIC",
            &[],
            "",
        )),
        request(message(
            &format!("BYE {target} SIP/2.0"),
            CALL,
            "7 BYE",
            &["Reason: SIP;cause=200;text=\"Zyxomatic hung up\"".to_owned()],
            "",
        )),
        answer(message("SIP/2.0 200 OK", CALL, "7 BYE", &[], "")),
        request(message(
            &format!("INVITE {target} SIP/2.0"),
            FAILED,
            &failed,
            &["X-Zyxomatic: \u{1}".to_owned()],
            "",
        )),
        answer(message(
            "SIP/2.0 486 Zyxomatic is out",
            FAILED,
            &failed,
            &[
                "Warning: 399 zyx-pbx.example.com \"Zyxomatic is out\"".to_owned(),
                "Reason: Q.850;cause=17;text=\"Zyxomatic is out\"".to_owned(),
            ],
            "",
        )),
    ];
    // The audio of the call, before its BYE.
    let audio = (0..20u16).map(|n| {
        let mut packet = vec![0x80, 0];
        packet.extend(n.to_be_bytes());
        packet.extend((u32::from(n) * 160).to_be_bytes());
        packet.extend(NUMBER.to_be_bytes());
        packet.extend([0xff; 160]);
        pcap_build::udp_frame(CALLER, CALLEE, 40000, 40000, &packet)
    });
    out.splice(4..4, audio);
    out
}

/// Every form of `marker`: plain, base64, base64url, hexadecimal, percent.
/// A base64 form starts at each of the three places in a group, without the
/// characters its neighbors change.
fn forms(marker: &str) -> Vec<String> {
    let mut out = vec![
        marker.to_owned(),
        marker.bytes().map(|b| format!("{b:02x}")).collect(),
        marker.bytes().map(|b| format!("%{b:02X}")).collect(),
    ];
    for pad in 0..3 {
        let bytes = [vec![0; pad], marker.as_bytes().to_vec()].concat();
        let whole = bytes.len() / 3 * 3;
        for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            let text = engine.encode(&bytes[..whole]);
            out.push(text[[0, 2, 3][pad]..].to_owned());
        }
    }
    out
}

/// The markers in `text`, in any form and any case.
fn found(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    MARKERS
        .iter()
        .flat_map(|marker| forms(marker))
        // A capitalized word in base64 is another text.
        .chain(forms("Zyxomatic"))
        .chain([format!("{NUMBER:08x}")])
        .filter(|form| lower.contains(&form.to_ascii_lowercase()))
        .collect()
}

/// The config: rules for each kind of container, in `syntax`.
fn config(home: &Path, out: &Path, syntax: &str) -> Result<String, TestError> {
    let key = home.join("signer.key");
    std::fs::copy(format!("{FIXTURES}/fake_grp.key"), &key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    }
    let mut chain = String::new();
    for name in ["fake_grp.crt", "fake_div.crt", "fake_ca_root.crt"] {
        chain.push_str(&std::fs::read_to_string(format!("{FIXTURES}/{name}"))?);
    }
    std::fs::write(home.join("chain.pem"), chain)?;
    let rule = |name: &str, extra: &str| {
        format!(
            "[[vcon.rule]]\nname = \"{name}\"\nwhen = \"method == 'INVITE'\"\ndir = \"{}\"\n{extra}\n",
            out.join(name).display()
        )
    };
    Ok(format!("[vcon]\nsyntax = \"{syntax}\"\n\n")
        + &rule(
            "leg",
            "audio = \"omit\"\nsip_messages = true\ndtmf_events = true\n\
             skill_header = \"X-Queue\"\ncampaign_header = \"X-Campaign\"\n\
             interaction_id_header = \"X-Interaction\"\n",
        )
        + &rule("call", "grouping = \"call\"\n")
        + &rule("inline", "audio = \"inline\"\n")
        + &rule(
            "url",
            "audio = \"url\"\naudio_url_base = \"https://media.example.net/a\"\n",
        )
        + &rule(
            "signed",
            &format!(
                "sign_key = \"{}\"\nsign_cert = \"{}\"\nsign_only = true\n",
                key.display(),
                home.join("chain.pem").display()
            ),
        ))
}

/// Every file below `dir`: its path from there, and what it holds. Of a signed
/// container that is its payload.
fn files(dir: &Path) -> Result<Vec<(String, String)>, TestError> {
    let mut out = Vec::new();
    let mut left: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(at) = left.pop() {
        for entry in std::fs::read_dir(at)? {
            let path = entry?.path();
            if path.is_dir() {
                left.push(path);
                continue;
            }
            let bytes = std::fs::read(&path)?;
            let text = match sipnab::output::vcon_jose::verify(&bytes) {
                Ok(payload) => String::from_utf8(payload)?,
                // An audio file is not text.
                Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
            };
            out.push((path.strip_prefix(dir)?.display().to_string(), text));
        }
    }
    Ok(out)
}

/// Every output of a run in `syntax` with the flags `redact`: the files of
/// each rule and of `--export-vcon-when`, their digests, and the stdout of
/// `--export-vcon`.
fn outputs(syntax: &str, redact: &[&str]) -> Result<Vec<(String, String)>, TestError> {
    let home = tempfile::tempdir()?;
    let capture = home.path().join("zyxomatic-15550123477.pcap");
    pcap_build::write_pcap(&capture, &frames())?;
    let out = home.path().join("out");
    let path = home.path().join("rules.toml");
    std::fs::write(&path, config(home.path(), &out, syntax)?)?;
    let single = home.path().join("single.toml");
    std::fs::write(&single, format!("[vcon]\nsyntax = \"{syntax}\"\n"))?;
    let messages = std::cell::RefCell::new(String::new());
    let run = |config: &Path, extra: &[&str]| -> Result<String, TestError> {
        let done = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(["-N", "-q", "--no-cli-print", "-I"])
            .arg(&capture)
            .arg("--config")
            .arg(config)
            .args(extra)
            .args(redact)
            .env("HOME", home.path())
            .output()?;
        let stderr = String::from_utf8_lossy(&done.stderr);
        assert!(done.status.success(), "{syntax} {extra:?}: {stderr}");
        messages.borrow_mut().push_str(&stderr);
        Ok(String::from_utf8(done.stdout)?)
    };
    let flags = out.join("flags").display().to_string();
    let digests = run(
        &path,
        &[
            "--export-vcon-when",
            "method == 'INVITE'",
            "--export-vcon-dir",
            &flags,
            "--vcon-digest",
        ],
    )?;
    // What is written of a call whose header asks for no record of it.
    let withheld = out.join("withheld").display().to_string();
    run(
        &single,
        &[
            "--export-vcon-when",
            "method == 'INVITE'",
            "--export-vcon-dir",
            &withheld,
            "--content-deny-header",
            "X-Customer",
            "--content-deny-tombstone",
        ],
    )?;
    let mut all = files(&out)?;
    // The digest lines name the files by the path the operator gave.
    all.push((
        "digests".to_owned(),
        digests.replace(&home.path().display().to_string(), ""),
    ));
    for call in [CALL, FAILED] {
        all.push(("stdout".to_owned(), run(&single, &["--export-vcon", call])?));
    }
    // The messages name the capture as the operator did.
    all.push((
        "stderr".to_owned(),
        messages
            .into_inner()
            .replace(&capture.display().to_string(), ""),
    ));
    Ok(all)
}

/// No output of a redacted run holds a marker, and what a diagnosis needs is
/// still there.
#[test]
fn no_output_of_a_redacted_run_holds_an_identity() -> Result<(), TestError> {
    for (syntax, flags) in [
        ("0.5.0", &["--redact"][..]),
        ("0.4.0", &["--redact"]),
        ("0.4.0", &["--redact", "--redact-keep-prefix", "3"]),
    ] {
        let all = outputs(syntax, flags)?;
        // Two calls for each of two rules and the flags, one or two for the
        // call rule, the digests and two runs of `--export-vcon`.
        assert!(all.len() >= 10, "{} outputs", all.len());
        for (name, text) in &all {
            let left = found(&format!("{name}\n{text}"));
            assert!(left.is_empty(), "{syntax} {name}: {left:?} in\n{text}");
            // A name made from the Call-ID would join the calls of one host.
            if let Ok(vcon) = serde_json::from_str::<serde_json::Value>(text)
                && name != "stdout"
            {
                let uuid = vcon["uuid"].as_str().ok_or("a uuid")?;
                assert!(
                    name.ends_with(&format!("/{uuid}.vcon.json")),
                    "{name}: {uuid}"
                );
            }
        }
        let text: String = all.into_iter().map(|(_, text)| text).collect();
        for kept in [
            "\"INVITE\"",
            "486",
            "PCMU/8000",
            "RTP/SAVP",
            "z9hG4bK",
            "TN-Validation-Passed",
            "Q.850;cause=17",
            "\"media_quality\"",
        ] {
            assert!(text.contains(kept), "{syntax}: {kept} is gone");
        }
    }
    Ok(())
}

/// The same outputs hold the markers without `--redact`, so the test above
/// measures something.
#[test]
fn the_same_outputs_hold_the_identities_without_redaction() -> Result<(), TestError> {
    let all = outputs("0.5.0", &[])?;
    let text: String = all
        .into_iter()
        .map(|(name, text)| format!("{name}\n{text}\n"))
        .collect();
    let lower = text.to_ascii_lowercase();
    for marker in MARKERS {
        assert!(lower.contains(marker), "{marker} is in no output");
    }
    Ok(())
}

/// Two containers of one run name each other by the uuid each has in its
/// file, and that uuid is not the one an unredacted export has.
#[test]
fn a_redacted_uuid_is_another_one_and_still_joins() -> Result<(), TestError> {
    let uuids = |redact: &[&str]| -> Result<Vec<String>, TestError> {
        Ok(outputs("0.5.0", redact)?
            .iter()
            .filter(|(name, _)| name.starts_with("flags"))
            .map(|(_, text)| serde_json::from_str::<serde_json::Value>(text))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .filter_map(|v| v["uuid"].as_str().map(str::to_owned))
            .collect())
    };
    let (plain, redacted) = (uuids(&[])?, uuids(&["--redact"])?);
    let counts = (plain.len(), redacted.len());
    assert_eq!(counts, (2, 2), "one container for each call");
    for uuid in &redacted {
        assert!(!plain.contains(uuid), "{uuid}");
        // The time of the call stays, as `start` does.
        assert!(plain.iter().any(|p| p[..13] == uuid[..13]), "{uuid}");
        assert_eq!(&uuid[14..15], "8", "{uuid}");
    }
    Ok(())
}
