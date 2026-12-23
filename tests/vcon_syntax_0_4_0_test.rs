// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `[vcon] syntax`, on the shipped binary.
//!
//! `syntax = "0.4.0"` is deprecated and exists for a store that refuses
//! `0.5.0`. Its promise is exact: the containers are the ones sipnab 0.5.295
//! wrote, the last release whose writer followed
//! draft-ietf-vcon-vcon-core-04. This file holds the binary to that promise
//! against digests the released 0.5.295 binary produced
//! (`tests/fixtures/vcon-syntax-0.4.0/golden.json`), for every committed
//! capture and for the `--redact`, withheld, audio, grouping, key event,
//! signed and encrypted paths.
//!
//! What is compared is every byte except the ones that cannot repeat:
//!
//! - the sipnab version, wherever a container carries it. A recording
//!   carries it too, in the comment its `LIST` chunk holds, so a recording
//!   is compared chunk by chunk with the version taken out of that comment,
//!   and the `content_hash` that names the recording is the hash of what is
//!   compared ([`riff_normalized`]);
//! - `created_at` and `updated_at` at the top of a container, the time of
//!   the run;
//! - a signature and a ciphertext, which cover those two. The payload a
//!   signature covers is decoded, and a ciphertext is decrypted with the
//!   fixture key, and what is inside is compared as above. The protected
//!   and unprotected headers are compared as they are.
//!
//! Two captures are held to a digest of their own ([`CORRECTED`]): 0.5.295
//! wrote a recording of two channels without `parties` where a channel could
//! not be attributed, which breaks core-04 section 4.3.4, and vcon-server
//! refuses such a container.
//!
//! To see a difference line by line, or to write the digests again, name
//! the released binary:
//!
//! ```text
//! gh release download v0.5.295 -R NormB/sipnab -p 'sipnab-0.5.295-aarch64-unknown-linux-gnu.tar.gz'
//! SIPNAB_0_5_295=/path/to/sipnab cargo test --features full --test vcon_syntax_0_4_0_test
//! SIPNAB_0_5_295=/path/to/sipnab SIPNAB_BLESS_VCON_0_4_0=1 cargo test --features full --test vcon_syntax_0_4_0_test
//! ```
#![cfg(all(unix, feature = "native", feature = "vcon"))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256, Sha512};
use sipnab::output::vcon_jose::{self, Form};

type TestError = Box<dyn std::error::Error>;

/// The release whose containers `syntax = "0.4.0"` reproduces.
const RELEASE: &str = "0.5.295";
/// Names the released binary, to compare against it directly.
const RELEASE_ENV: &str = "SIPNAB_0_5_295";
/// With [`RELEASE_ENV`], writes [`GOLDEN`] from the released binary.
const BLESS_ENV: &str = "SIPNAB_BLESS_VCON_0_4_0";
/// The digests the released binary produced, one per case and capture.
const GOLDEN: &str = "tests/fixtures/vcon-syntax-0.4.0/golden.json";
/// The cases 0.5.295 wrote against the draft, and the digest of what is
/// written now: each channel of a recording of two has a party, one that is
/// not known where the capture does not name it (rule `4.3.4-channels`).
const CORRECTED: [(&str, &str); 2] = [
    (
        "audio/tests/fixtures/stun_sdp_mismatch.pcap",
        "1c9b671530234550ef59b752988dae1fe2e1fabe6085b8d3498389303d1f6bae",
    ),
    (
        "audio/tests/pcap-samples/SIP_DTMF2.cap",
        "5419db08c9aa528426bfcc16e5ff4a9bdfe39a64fc13c5c52ca469df609453ee",
    ),
];
/// The sipnab version in a normalized container.
const VERSION_MARK: &str = "{sipnab-version}";
/// The run's clock in a normalized container.
const CLOCK_MARK: &str = "{clock}";
/// The syntax setting under test.
const SYNTAX_0_4_0: &str = "[vcon]\nsyntax = \"0.4.0\"\n";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Every capture file committed under `tests/fixtures` and
/// `tests/pcap-samples`, as a path from the repository root.
fn captures() -> Result<Vec<String>, TestError> {
    fn walk(dir: &Path, found: &mut Vec<String>) -> Result<(), TestError> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, found)?;
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "pcap" | "pcapng" | "cap"))
            {
                found.push(
                    path.strip_prefix(root())?
                        .to_str()
                        .ok_or("capture path is not UTF-8")?
                        .to_string(),
                );
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    for dir in ["tests/fixtures", "tests/pcap-samples"] {
        walk(&root().join(dir), &mut found)?;
    }
    found.sort();
    Ok(found)
}

/// One run to compare: a capture, the flags, and the configuration.
struct Case {
    /// `<kind>/<capture>`, the key in [`GOLDEN`].
    name: String,
    capture: String,
    /// Flags after `-I <capture>`. `{out}` is the output directory and
    /// `{home}` the scratch home.
    args: Vec<&'static str>,
    /// Configuration after the `[vcon]` section. `{out}`, `{home}` and
    /// `{fixtures}` as above.
    config: &'static str,
    /// Text the normalized output must hold, so the case is known to reach
    /// the branch it is here for.
    marker: Option<&'static str>,
}

/// The flags that write every call of a capture to `{out}`.
const EVERY_CALL: [&str; 4] = [
    "--export-vcon-when",
    "call_id =~ '.'",
    "--export-vcon-dir",
    "{out}",
];

const G711: &str = "tests/pcap-samples/sip-rtp-g711.pcap";

/// The sweeps over every capture, then the rule-written forms.
fn cases() -> Result<Vec<Case>, TestError> {
    let sweeps: [(&str, &[&str]); 4] = [
        ("plain", &[]),
        (
            "redact",
            &["--redact", "--redact-key-file", "{home}/redact.key"],
        ),
        (
            "withheld",
            &[
                "--content-deny-header",
                "User-Agent",
                "--content-deny-tombstone",
            ],
        ),
        ("audio", &["--retain-audio"]),
    ];
    let mut all = Vec::new();
    for capture in captures()? {
        for (kind, flags) in sweeps {
            let mut args = flags.to_vec();
            args.extend(EVERY_CALL);
            all.push(Case {
                name: format!("{kind}/{capture}"),
                capture: capture.clone(),
                args,
                config: "",
                marker: None,
            });
        }
    }
    let rules: [(&str, &str, &str, &str); 9] = [
        (
            "transfer",
            "tests/fixtures/refer/refer-transfer.pcap",
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\n",
            "\"type\": \"transfer\"",
        ),
        (
            "recording-set",
            G711,
            "[limits]\nmax_audio_frames = 50\n\n[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\naudio = \"inline\"\n",
            "\"type\": \"recording-set\"",
        ),
        (
            "audio-url",
            G711,
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\naudio = \"url\"\naudio_url_base = \"https://media.example.com/a\"\n",
            "\"url\": \"https://media.example.com/a/",
        ),
        (
            "call-legs",
            "tests/fixtures/xcid/asterisk-22-xcid.pcap",
            "[sip]\nxcid_headers = [\"X-CID\"]\n\n[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\ngrouping = \"call\"\n",
            "sipnab-call-legs",
        ),
        (
            "key-events-info",
            "tests/pcap-samples/DTMFsipinfo.pcap",
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\naudio = \"omit\"\ndtmf_events = true\n",
            "\"event\": \"keydown\"",
        ),
        (
            "key-events-rtp",
            "tests/pcap-samples/SIP_DTMF2.cap",
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\ndtmf_events = true\n",
            "\"event\": \"keydown\"",
        ),
        (
            "signed",
            G711,
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\naudio = \"inline\"\nsign_only = true\nsign_key = \"{home}/fake_grp.key\"\nsign_cert = \"{home}/chain.pem\"\n",
            "\"party_history\"",
        ),
        (
            "encrypted",
            G711,
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\naudio = \"inline\"\nencrypt_to = \"{fixtures}/fake_grp.crt\"\nsign_key = \"{home}/fake_grp.key\"\nsign_cert = \"{home}/chain.pem\"\n",
            "\"party_history\"",
        ),
        (
            "encrypted-gzip",
            G711,
            "[[vcon.rule]]\nname = \"r\"\nwhen = \"call_id =~ '.'\"\ndir = \"{out}\"\ncompress = \"gzip\"\nencrypt_to = \"{fixtures}/fake_grp.crt\"\nsign_key = \"{home}/fake_grp.key\"\nsign_cert = \"{home}/chain.pem\"\n",
            "\"party_history\"",
        ),
    ];
    for (kind, capture, config, marker) in rules {
        all.push(Case {
            name: format!("{kind}/{capture}"),
            capture: capture.to_string(),
            args: Vec::new(),
            config,
            marker: Some(marker),
        });
    }
    Ok(all)
}

/// A scratch home holding the fixture signing key, its chain and the
/// redaction key.
fn home() -> Result<tempfile::TempDir, TestError> {
    use std::os::unix::fs::PermissionsExt as _;
    let home = tempfile::tempdir()?;
    let fixtures = root().join("tests/fixtures/vcon-jose");
    let key = home.path().join("fake_grp.key");
    std::fs::copy(fixtures.join("fake_grp.key"), &key)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    let mut pem = String::new();
    for name in ["fake_grp.crt", "fake_div.crt", "fake_ca_root.crt"] {
        pem.push_str(&std::fs::read_to_string(fixtures.join(name))?);
    }
    std::fs::write(home.path().join("chain.pem"), pem)?;
    let redact = home.path().join("redact.key");
    std::fs::write(
        &redact,
        "a fixed key, so one subscriber is one token in every run\n",
    )?;
    std::fs::set_permissions(&redact, std::fs::Permissions::from_mode(0o600))?;
    Ok(home)
}

/// A container with the bytes that cannot repeat replaced: the version, and
/// the run's clock, which is the value of the top-level `created_at`
/// wherever it stands. The identity-only container of a deny header dates
/// its one attachment with it too.
fn normalized(text: &str, version: &str, recordings: &[(String, String)]) -> String {
    let mut out = text.to_string();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        let mut bodies = Vec::new();
        inline_bodies(&value, &mut bodies);
        for body in bodies {
            if let Ok(raw) = URL_SAFE_NO_PAD.decode(body)
                && let Some(riff) = riff_normalized(&raw, version)
            {
                out = out
                    .replace(
                        &format!("\"{body}\""),
                        &format!("\"{{riff {}}}\"", hex(&Sha256::digest(&riff))),
                    )
                    .replace(&content_hash(&raw), &content_hash(&riff));
            }
        }
    }
    for (was, now) in recordings {
        out = out.replace(was, now);
    }
    let out = out.replace(version, VERSION_MARK);
    // `created_at` is the third member, before anything a container holds.
    let member = "\"created_at\":";
    let clock = out.find(member).and_then(|at| {
        let open = at + member.len() + out[at + member.len()..].find('"')?;
        let close = open + 1 + out[open + 1..].find('"')?;
        Some(out[open..=close].to_string())
    });
    match clock {
        Some(clock) => out.replace(&clock, &format!("\"{CLOCK_MARK}\"")),
        None => out,
    }
}

/// Every `body` a container holds in line as base64url, wherever it stands.
fn inline_bodies<'a>(value: &'a serde_json::Value, found: &mut Vec<&'a str>) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("encoding").and_then(|e| e.as_str()) == Some("base64url")
                && let Some(body) = map.get("body").and_then(|b| b.as_str())
            {
                found.push(body);
            }
            for inner in map.values() {
                inline_bodies(inner, found);
            }
        }
        serde_json::Value::Array(items) => {
            for inner in items {
                inline_bodies(inner, found);
            }
        }
        _ => {}
    }
}

/// A `content_hash` as sipnab writes it: `sha512-` and the base64url digest.
fn content_hash(bytes: &[u8]) -> String {
    format!("sha512-{}", URL_SAFE_NO_PAD.encode(Sha512::digest(bytes)))
}

/// A RIFF file as bytes to compare, or `None` for bytes that are not one.
///
/// sipnab ends a recording with a `LIST` chunk whose comment names the
/// sipnab version, so the file's bytes, its sizes and its `content_hash`
/// differ from one release to the next. What is returned holds every chunk
/// in order: a chunk outside a `LIST` as it is, with its size, and a chunk
/// inside one as its identifier and its text, without the version, the
/// size and the padding. The two sizes left out are the file's and the
/// `LIST` chunk's, which only count what is still compared.
fn riff_normalized(bytes: &[u8], version: &str) -> Option<Vec<u8>> {
    fn chunks(mut rest: &[u8], in_list: bool, version: &[u8], out: &mut Vec<u8>) -> Option<()> {
        while !rest.is_empty() {
            let id = rest.get(..4)?;
            let size =
                usize::try_from(u32::from_le_bytes(rest.get(4..8)?.try_into().ok()?)).ok()?;
            let payload = rest.get(8..8 + size)?;
            out.extend_from_slice(id);
            if id == b"LIST" {
                out.extend_from_slice(payload.get(..4)?);
                chunks(payload.get(4..)?, true, version, out)?;
            } else if in_list {
                let end = payload.iter().rposition(|b| *b != 0).map_or(0, |at| at + 1);
                let mut text = payload.get(..end)?;
                while let Some(at) = text.windows(version.len()).position(|w| w == version) {
                    out.extend_from_slice(text.get(..at)?);
                    out.extend_from_slice(VERSION_MARK.as_bytes());
                    text = text.get(at + version.len()..)?;
                }
                out.extend_from_slice(text);
                out.push(0);
            } else {
                out.extend_from_slice(rest.get(4..8)?);
                out.extend_from_slice(payload);
            }
            // A chunk of odd size is followed by one byte of padding.
            rest = rest.get((8 + size + (size & 1)).min(rest.len())..)?;
        }
        Some(())
    }
    if bytes.get(..4)? != b"RIFF" {
        return None;
    }
    let mut out = bytes.get(..4)?.to_vec();
    out.extend_from_slice(bytes.get(8..12)?);
    chunks(bytes.get(12..)?, false, version.as_bytes(), &mut out)?;
    Some(out)
}

/// A General JWS JSON as text to compare: each signature's two headers,
/// then the payload it covers, normalized. The signature is left out.
fn signed(
    jws: &serde_json::Value,
    version: &str,
    recordings: &[(String, String)],
) -> Result<String, TestError> {
    let mut out = String::new();
    for signature in jws["signatures"].as_array().ok_or("no signatures")? {
        let protected = URL_SAFE_NO_PAD.decode(signature["protected"].as_str().unwrap_or(""))?;
        out.push_str(&format!(
            "protected {}\nheader {}\n",
            String::from_utf8(protected)?,
            signature["header"]
        ));
    }
    let mut payload = URL_SAFE_NO_PAD.decode(jws["payload"].as_str().ok_or("no payload")?)?;
    if payload.starts_with(&[0x1f, 0x8b]) {
        payload = vcon_jose::gunzip_capped(payload.as_slice(), 1 << 26)?;
    }
    out.push_str(&normalized(
        &String::from_utf8(payload)?,
        version,
        recordings,
    ));
    Ok(out)
}

/// One written file as text to compare. `recordings` holds, for each
/// recording written beside the containers, the `content_hash` of the file
/// and the one of what is compared in its place.
fn comparable(
    name: &str,
    bytes: &[u8],
    key_pem: &str,
    version: &str,
    recordings: &[(String, String)],
) -> Result<String, TestError> {
    if !name.ends_with(".json") {
        // A recording a rule wrote beside its container.
        return Ok(match riff_normalized(bytes, version) {
            Some(riff) => hex(&Sha256::digest(riff)),
            None => hex(&Sha256::digest(bytes)),
        });
    }
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    match vcon_jose::form_of(&value) {
        Form::Encrypted => {
            let protected = URL_SAFE_NO_PAD.decode(value["protected"].as_str().unwrap_or(""))?;
            let mut out = format!(
                "protected {}\nunprotected {}\n",
                String::from_utf8(protected)?,
                value["unprotected"]
            );
            for recipient in value["recipients"].as_array().ok_or("no recipients")? {
                out.push_str(&format!("recipient {}\n", recipient["header"]));
            }
            let jws = vcon_jose::decrypt(bytes, key_pem)?;
            out.push_str(&signed(
                &serde_json::from_slice(&jws)?,
                version,
                recordings,
            )?);
            Ok(out)
        }
        Form::Signed => signed(&value, version, recordings),
        _ => Ok(normalized(std::str::from_utf8(bytes)?, version, recordings)),
    }
}

/// Run `bin` over the case and return each file it wrote, by name, as text
/// to compare. `section` is the `[vcon]` section the configuration opens
/// with.
fn written(
    bin: &Path,
    version: &str,
    case: &Case,
    section: &str,
    home: &Path,
    stage: &Path,
) -> Result<BTreeMap<String, String>, TestError> {
    let out = tempfile::tempdir()?;
    let fill = |text: &str| {
        text.replace("{out}", &out.path().display().to_string())
            .replace("{home}", &home.display().to_string())
            .replace(
                "{fixtures}",
                &root()
                    .join("tests/fixtures/vcon-jose")
                    .display()
                    .to_string(),
            )
    };
    let config = out.path().join("sipnab.toml");
    // `[vcon]` first: a rule's own table would otherwise claim the key.
    std::fs::write(&config, format!("{section}\n{}", fill(case.config)))?;
    let ran = Command::new(bin)
        .current_dir(stage)
        .args(["-N", "-q", "--no-cli-print", "--node-name", "golden", "-I"])
        .arg(staged_name(&case.capture))
        .arg("--config")
        .arg(&config)
        .args(case.args.iter().map(|a| fill(a)))
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .output()?;
    // A file that is not a capture is refused by both binaries alike, and
    // writes nothing.
    let _ = ran.status;
    let key_pem = std::fs::read_to_string(home.join("fake_grp.key"))?;
    let mut raw = BTreeMap::new();
    for entry in std::fs::read_dir(out.path())? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("file name")?
            .to_string();
        if path.is_file() && name != "sipnab.toml" {
            raw.insert(name, std::fs::read(&path)?);
        }
    }
    let recordings: Vec<(String, String)> = raw
        .iter()
        .filter(|(name, _)| !name.ends_with(".json"))
        .filter_map(|(_, bytes)| {
            let riff = riff_normalized(bytes, version)?;
            Some((content_hash(bytes), content_hash(&riff)))
        })
        .collect();
    let mut files = BTreeMap::new();
    for (name, bytes) in raw {
        let text = comparable(&name, &bytes, &key_pem, version, &recordings)
            .map_err(|e| format!("{}: {name}: {e}", case.name))?;
        files.insert(name, text);
    }
    Ok(files)
}

/// The name a capture is read by: its path from the repository root with
/// every separator and dot written `_`.
///
/// sipnab seeds a container's uuid with the absolute path of its capture
/// (`capture_identity_key` in `src/output/vcon.rs`), so a capture read by
/// its path would give every container a uuid that depends on where the
/// checkout is, and the committed digests would hold on one host only. A
/// name with no separator and no capture extension is not made absolute:
/// the name alone is the seed, the same in any directory.
fn staged_name(capture: &str) -> String {
    capture.replace(['/', '.'], "_")
}

/// A directory of this run's own, holding each capture as a link under its
/// [`staged_name`]. Both binaries run in it. Nothing in it is shared with
/// another run, so two checkouts on one host do not meet.
fn stage(captures: &[String]) -> Result<tempfile::TempDir, TestError> {
    let stage = tempfile::tempdir()?;
    for capture in captures {
        // Two captures with one name fail here: the second link exists.
        std::os::unix::fs::symlink(
            root().join(capture),
            stage.path().join(staged_name(capture)),
        )
        .map_err(|e| format!("{capture}: {e}"))?;
    }
    Ok(stage)
}

/// One digest over every file of a case: names and texts, in name order.
fn digest(files: &BTreeMap<String, String>) -> String {
    let mut hash = Sha256::new();
    for (name, text) in files {
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(text.as_bytes());
        hash.update([0]);
    }
    hex(&hash.finalize())
}

/// Lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The first line at which two texts part, for a failure message.
fn first_difference(ours: &str, theirs: &str) -> String {
    for (n, (a, b)) in ours.lines().zip(theirs.lines()).enumerate() {
        if a != b {
            let clip = |s: &str| s.chars().take(300).collect::<String>();
            return format!(
                "line {}:\n  0.4.0 syntax: {}\n  {RELEASE}:      {}",
                n + 1,
                clip(a),
                clip(b)
            );
        }
    }
    format!(
        "{} line(s) against {}",
        ours.lines().count(),
        theirs.lines().count()
    )
}

/// `syntax = "0.4.0"` writes, for every committed capture and every form,
/// the container sipnab 0.5.295 wrote.
#[test]
fn the_0_4_0_syntax_writes_what_0_5_295_wrote() -> Result<(), TestError> {
    let stage = stage(&captures()?)?;
    let home = home()?;
    let ours_bin = Path::new(env!("CARGO_BIN_EXE_sipnab"));
    let release = std::env::var_os(RELEASE_ENV).map(PathBuf::from);
    let bless = std::env::var_os(BLESS_ENV).is_some();
    if bless && release.is_none() {
        return Err(format!("{BLESS_ENV} needs {RELEASE_ENV}=/path/to/sipnab-{RELEASE}").into());
    }
    let golden_path = root().join(GOLDEN);
    let golden: BTreeMap<String, serde_json::Value> = if bless {
        BTreeMap::new()
    } else {
        serde_json::from_str(&std::fs::read_to_string(&golden_path)?)?
    };

    let all = cases()?;
    let mut blessed = BTreeMap::new();
    let mut failures = Vec::new();
    let mut containers = 0usize;
    for case in &all {
        let ours = written(
            ours_bin,
            env!("CARGO_PKG_VERSION"),
            case,
            SYNTAX_0_4_0,
            home.path(),
            stage.path(),
        )?;
        containers += ours.len();
        if let Some(marker) = case.marker
            && !ours.values().any(|text| text.contains(marker))
        {
            failures.push(format!("{}: nothing written holds {marker}", case.name));
        }
        let ours_digest = digest(&ours);
        let corrected = CORRECTED.iter().find(|(name, _)| *name == case.name);
        if let Some((name, expected)) = corrected
            && *expected != ours_digest
        {
            failures.push(format!(
                "{name}: digest {ours_digest}, corrected {expected}"
            ));
        }
        if let Some(release) = &release {
            let theirs = written(release, RELEASE, case, "", home.path(), stage.path())?;
            for (name, text) in theirs.iter().filter(|_| corrected.is_none()) {
                match ours.get(name) {
                    None => failures.push(format!("{}: {name} is not written", case.name)),
                    Some(mine) if mine != text => failures.push(format!(
                        "{}: {name} differs at {}",
                        case.name,
                        first_difference(mine, text)
                    )),
                    Some(_) => {}
                }
            }
            for name in ours.keys().filter(|n| !theirs.contains_key(*n)) {
                failures.push(format!(
                    "{}: {name} is written, and {RELEASE} wrote none",
                    case.name
                ));
            }
            blessed.insert(
                case.name.clone(),
                serde_json::json!({ "files": theirs.len(), "sha256": digest(&theirs) }),
            );
        } else {
            let expected = golden
                .get(&case.name)
                .ok_or_else(|| format!("{}: not in {GOLDEN}; see this file's header", case.name))?;
            if corrected.is_none() && expected["sha256"] != ours_digest.as_str() {
                failures.push(format!(
                    "{}: {} file(s) with digest {ours_digest}; {RELEASE} wrote {} with {}",
                    case.name,
                    ours.len(),
                    expected["files"],
                    expected["sha256"]
                ));
            }
        }
    }
    if bless {
        std::fs::create_dir_all(golden_path.parent().ok_or("golden directory")?)?;
        std::fs::write(&golden_path, serde_json::to_string_pretty(&blessed)? + "\n")?;
    } else if release.is_none() {
        let stale: Vec<&String> = golden
            .keys()
            .filter(|k| !all.iter().any(|c| &c.name == *k))
            .collect();
        assert!(
            stale.is_empty(),
            "{GOLDEN} names cases that no longer run: {stale:?}"
        );
    }
    assert!(
        failures.is_empty(),
        "{} of {} case(s) differ from sipnab {RELEASE}. Set {RELEASE_ENV} to the released binary \
         to see each difference by line.\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
    assert!(containers > 2000, "only {containers} file(s) compared");
    Ok(())
}

/// Run sipnab over one capture with `config` and return the run.
fn run(
    config: &str,
    extra: &[&str],
) -> Result<(std::process::Output, tempfile::TempDir), TestError> {
    let work = tempfile::tempdir()?;
    let path = work.path().join("sipnab.toml");
    std::fs::write(&path, config)?;
    let out = work.path().join("out");
    let ran = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .current_dir(root())
        .args(["-N", "-q", "--no-cli-print", "-I", G711, "--config"])
        .arg(&path)
        .args(extra)
        .args(["--export-vcon-when", "call_id =~ '.'", "--export-vcon-dir"])
        .arg(&out)
        .env("HOME", work.path())
        .env("NO_COLOR", "1")
        .output()?;
    Ok((ran, work))
}

/// The `vcon` member of each container a [`run`] wrote.
fn versions(work: &Path) -> Result<Vec<String>, TestError> {
    let mut found = Vec::new();
    let out = work.join("out");
    if out.is_dir() {
        for entry in std::fs::read_dir(out)? {
            let value: serde_json::Value = serde_json::from_slice(&std::fs::read(entry?.path())?)?;
            found.push(value["vcon"].as_str().unwrap_or("").to_string());
        }
    }
    Ok(found)
}

/// With no setting, and with `syntax = "0.5.0"`, the writer names `0.5.0`
/// and the log says nothing about the syntax.
#[test]
fn the_default_syntax_is_0_5_0() -> Result<(), TestError> {
    for config in ["", "[vcon]\nsyntax = \"0.5.0\"\n"] {
        let (ran, work) = run(config, &[])?;
        let err = String::from_utf8_lossy(&ran.stderr);
        assert!(ran.status.success(), "{err}");
        assert_eq!(versions(work.path())?, ["0.5.0", "0.5.0"], "{config}");
        assert!(!err.contains("[vcon] syntax"), "{err}");
    }
    Ok(())
}

/// `syntax = "0.4.0"` names `0.4.0`, and the log says once that the setting
/// is in use and deprecated.
#[test]
fn the_deprecated_syntax_is_announced_once() -> Result<(), TestError> {
    let (ran, work) = run(SYNTAX_0_4_0, &[])?;
    let err = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{err}");
    assert_eq!(versions(work.path())?, ["0.4.0", "0.4.0"], "{err}");
    assert_eq!(err.matches("[vcon] syntax = \"0.4.0\"").count(), 1, "{err}");
    assert!(err.contains("deprecated"), "{err}");
    Ok(())
}

/// Any other value is refused when the configuration loads, by a run and by
/// `--dump-config`, and the refusal names the two values sipnab accepts.
#[test]
fn any_other_syntax_is_refused_at_config_load() -> Result<(), TestError> {
    for value in ["\"0.3.0\"", "\"0.6.0\"", "\"\"", "\"0.5\"", "5"] {
        let config = format!("[vcon]\nsyntax = {value}\n");
        for extra in [&[][..], &["--dump-config"][..]] {
            let (ran, work) = run(&config, extra)?;
            let err = String::from_utf8_lossy(&ran.stderr);
            assert!(!ran.status.success(), "{value} {extra:?} was accepted");
            if value.starts_with('"') {
                assert!(
                    err.contains("[vcon] syntax")
                        && err.contains("\"0.5.0\"")
                        && err.contains("\"0.4.0\""),
                    "{value}: {err}"
                );
            } else {
                // Not a string: the TOML reader refuses it, naming the key.
                assert!(err.contains("vcon.syntax"), "{value}: {err}");
            }
            assert!(
                versions(work.path())?.is_empty(),
                "{value} wrote a container"
            );
        }
    }
    Ok(())
}
