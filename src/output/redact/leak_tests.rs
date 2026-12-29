// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! No marker survives redaction, whatever holds it and however it is encoded.
//!
//! Each marker stands for something about a person. It is put, plain and
//! encoded, into every place of every header the redactor knows, into headers
//! it does not know, and into every line and attribute of an SDP body.

use super::allow::{ADDRESS_PARAMS, HEADERS, TEL_PARAMS, URI_PARAMS, VIA_PARAMS, header_table};
use super::{RedactionKey, RedactionPolicy, Redactor};

type TestError = Box<dyn std::error::Error>;

/// A name, numbers of eleven, ten and seven digits, one in groups, an address
/// of each family and a host. The number of ten digits fits in 32 bits.
const MARKERS: &[&str] = &[
    "zyxomatic",
    "15550123477",
    "4155550123",
    "5550123",
    "202-555-010-6",
    "203.0.113.77",
    "2001:db8:77::77",
    "zyx-pbx.example.com",
];

/// `bytes` in base64 with no padding, with `62` and `63` as the last two
/// characters of the alphabet.
fn base64(bytes: &[u8], last: [char; 2]) -> String {
    let alphabet: Vec<char> = ('A'..='Z')
        .chain('a'..='z')
        .chain('0'..='9')
        .chain(last)
        .collect();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let word = (0..3).fold(0usize, |w, i| {
            w << 8 | usize::from(chunk.get(i).copied().unwrap_or(0))
        });
        for i in 0..=chunk.len() {
            out.push(alphabet[word >> (18 - 6 * i) & 63]);
        }
    }
    out
}

/// `marker` as it is, and in base64, base64url, hexadecimal and percent
/// encoding.
fn forms(marker: &str) -> Vec<String> {
    let bytes = marker.as_bytes();
    vec![
        marker.to_owned(),
        base64(bytes, ['+', '/']),
        base64(bytes, ['-', '_']),
        bytes.iter().map(|b| format!("{b:02x}")).collect(),
        bytes.iter().map(|b| format!("%{b:02X}")).collect(),
    ]
}

/// Header values with `M` in every place a grammar has.
fn templates() -> Vec<String> {
    let every = |lists: &[super::allow::Params]| -> String {
        lists
            .iter()
            .flat_map(|list| list.iter())
            .map(|(name, _)| format!(";{name}=M;{name}=\"M\""))
            .collect()
    };
    let uri_params = every(&[URI_PARAMS, TEL_PARAMS]);
    let params = every(&[ADDRESS_PARAMS, VIA_PARAMS]);
    [
        "M",
        "M M",
        "M, M",
        "M;M;M=M",
        "x;M",
        "x;y=M",
        "\"M\"",
        "\"a;M\"",
        "\"a\\\" <sip:x@y>;M\" <sip:M@M>",
        "\"M",
        "<M",
        "<M>M",
        "M <sip:x@y>",
        "<sip:x@y> M",
        "<sip:x@y>, M",
        "sip:M",
        "SIP:M@M",
        "sIpS:M:M@M:5060",
        "<sip:M;M=M@M;M=M?M=M&M>",
        "<sip:x@y:M>",
        "<sip:x@y?Replaces=M%40M%3Bto-tag%3DM&Subject=M>",
        "<sip:x@y?Authorization=M&X-M=M>",
        "<tel:M;ext=M;M=M>",
        "<tel:+M>",
        "<urn:M:M>",
        "<https://M/M?M=M#M>",
        "<mailto:M@M>",
        "<cid:M@M>",
        "<data:text/plain,M>",
        "SIP/2.0/UDP M:5060;branch=z9hG4bKM;received=M;rport=M;M=M;M",
        "SIP/2.0/M M",
        "M/2.0/UDP M",
        "SIP/2.0/UDP [M]:M;branch=M",
        "1 M",
        "M M INVITE",
        "SIP/2.0/UDP x;rport=M;ttl=M;keep=M",
        "M INVITE",
        "1 2 M",
        "399 M \"M\"",
        "399 M:M M, M M M",
        "120 (M);duration=M;M",
        "SIP;cause=M;text=\"M\";M=M",
        "Q.850;cause=16;text=M",
        "application/sdp;M=M;boundary=\"M\"",
        "active;expires=M;reason=M",
        "void;M",
        "icid-value=M;icid-generated-at=M;orig-ioi=M;term-ioi=\"M\";transit-ioi=\"M.1,void.2,M\";M=M;M",
        "icid-value=\"a;M\";related-icid=M",
        "Asterisk PBX M",
        "Asterisk-M",
        "M;remote=M",
        "00000000000000000000000000000000;remote=M;M",
        "id;M",
        "Mon, 25 Dec 2023 M",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([
        format!("<sip:M{uri_params}@M{uri_params}>{params}"),
        format!("SIP/2.0/UDP M{params}"),
        format!("x{params}"),
    ])
    .collect()
}

/// Header names nobody has heard of, one with the marker in it, and the
/// compact forms.
fn unknown_and_compact_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "M",
        "X-M",
        "X-Customer",
        "Zq7-Vb",
        "P-Zyx-Info",
        "Identityy",
    ]
    .map(str::to_owned)
    .to_vec();
    names.extend(('a'..='z').map(String::from));
    // Names from a fixed sequence, so that a failure repeats.
    let mut state = 0x5eed_u32;
    for _ in 0..32 {
        let mut name = String::new();
        for _ in 0..9 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            name.push(char::from(
                b'a' + u8::try_from(state >> 16 & 0xff).unwrap_or(0) % 26,
            ));
        }
        names.push(name);
    }
    names
}

/// Fails when `text` has any form of `marker`, in any case.
fn assert_clean(text: &str, marker: &str, from: &str) {
    let lower = text.to_ascii_lowercase();
    for form in forms(marker) {
        assert!(
            !lower.contains(&form.to_ascii_lowercase()),
            "{form} survived\nfrom: {from}\nto:   {text}"
        );
    }
}

/// Calls `check` with a redactor of each syntax: pseudonyms, and references.
fn with_each_redactor(check: impl Fn(&Redactor<'_>)) {
    let policy = RedactionPolicy::new(RedactionKey::from_secret(crate::test_material::key_bytes(
        "leak-tests",
    )));
    check(&policy.redactor());
    let referencing = policy.redactor();
    referencing.begin_references(std::collections::BTreeSet::new());
    check(&referencing);
}

/// Every header of the table, every compact name and names sipnab does not
/// know, with every marker in every place, plain and encoded.
#[test]
fn no_header_carries_a_marker_through() {
    let names: Vec<String> = HEADERS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .chain(unknown_and_compact_names())
        .collect();
    let templates = templates();
    with_each_redactor(|r| {
        for marker in MARKERS {
            for form in forms(marker) {
                for name in &names {
                    let name = name.replace('M', &form);
                    for template in &templates {
                        let value = template.replace('M', &form);
                        if let Some((written, redacted)) = r.header(&name, &value) {
                            let line = format!("{written}: {redacted}");
                            assert_clean(&line, marker, &format!("{name}: {value}"));
                        }
                    }
                }
            }
        }
    });
}

/// Every line type and every attribute of an SDP body.
#[test]
fn no_sdp_line_carries_a_marker_through() {
    let lines = [
        "o=M M M IN IP4 M",
        "o=- 1 2 IN IP4 M",
        "o=M",
        "c=IN IP4 M",
        "c=IN IP6 M/127/M",
        "c=M M M",
        "m=audio M RTP/AVP 0 M",
        "m=M 1 M M",
        "m=audio 40000/M RTP/AVP 0",
        "b=M:M",
        "b=AS:M",
        "a=M",
        "a=M:M",
        "a=rtpmap:0 M/M/M",
        "a=rtpmap:M PCMU/8000",
        "a=fmtp:101 M",
        "a=fmtp:101 mode=M;M=M;M",
        "a=candidate:M 1 UDP 2130706431 M 40000 typ host raddr M rport M ufrag M M",
        "a=candidate:M M M M M M typ M",
        "a=ssrc:1234 cname:M",
        "a=ssrc:M msid:M M",
        "a=ssrc-group:FID M M",
        "a=fmtp:101 0-15,M",
        "a=fingerprint:sha-256 M",
        "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:M",
        "a=rtcp:40001 IN IP4 M",
        "a=rtcp:M",
        "a=extmap:1/sendrecv urn:M M",
        "M",
        "M=M",
    ]
    .map(str::to_owned)
    .into_iter()
    .chain(('a'..='z').map(|kind| format!("{kind}=M")))
    .chain(super::sdp::attribute_names().flat_map(|name| {
        [
            format!("a={name}:M"),
            format!("a={name}:0 M"),
            format!("a={name}:M M;M=M"),
        ]
    }))
    .collect::<Vec<_>>()
    .join("\r\n");
    with_each_redactor(|r| {
        for marker in MARKERS {
            for form in forms(marker) {
                let body = lines.replace('M', &form);
                for (from, to) in body.lines().zip(r.sdp(&body).lines()) {
                    assert_clean(to, marker, from);
                }
            }
        }
    });
}

/// Numbers of two digits that would spell a telephone number together do not
/// stay where a list of numbers may stand. Those the body declares do.
#[test]
fn a_telephone_number_in_groups_is_no_list_of_numbers() {
    with_each_redactor(|r| {
        let body = "m=audio 40000 RTP/AVP 0 55 50 42 3\r\na=group:BUNDLE 55 50 42 3\r\n";
        let redacted = r.sdp(body);
        assert!(
            redacted.starts_with("m=audio 40000 RTP/AVP 0 "),
            "{redacted}"
        );
        // Whole words: a token of hexadecimal digits may end in 55.
        let mut words = redacted.split(|c: char| !c.is_alphanumeric());
        assert!(!words.any(|word| word == "55"), "{redacted}");
        let declared = "a=group:BUNDLE 0 1\r\nm=audio 40000 RTP/AVP 0 96\r\n\
                        a=rtpmap:96 opus/48000\r\na=mid:0\r\na=mid:1\r\n";
        assert_eq!(r.sdp(declared), declared, "declared numbers stay");
        let index = |value: &str| r.header("History-Info", &format!("<sip:a@b>;index={value}"));
        let ends = |value: &str| {
            index(value).is_some_and(|(_, line)| line.ends_with(&format!(";index={value}")))
        };
        for (value, stays) in [("1.2.1", true), ("1.1.12", true), ("1.55.50.42", false)] {
            assert_eq!(ends(value), stays, "index={value}: {:?}", index(value));
        }
    });
}

/// The long sequence numbers of one call keep their steps, however large, and
/// are the same whatever else the run redacted. Two calls differ.
#[test]
fn a_long_sequence_number_keeps_its_steps_within_a_call() {
    let policy = RedactionPolicy::new(RedactionKey::from_secret(crate::test_material::key_bytes(
        "sequence-test",
    )));
    let numbers = [5_550_123, 5_551_023, 5_553_123, 5_653_123];
    let (busy, alone) = (policy.redactor(), policy.redactor());
    busy.begin_call("other");
    let other = busy.sequence(numbers[0]);
    busy.begin_call("call");
    alone.begin_call("call");
    let shown = numbers.map(|n| busy.sequence(n));
    let again = numbers.map(|n| alone.sequence(n));
    assert_eq!(shown, again, "another call in the run changes nothing");
    assert_ne!(shown[0], other, "two calls move by two distances");
    for (from, to) in numbers.iter().zip(shown) {
        assert_eq!(to.wrapping_sub(shown[0]), from - numbers[0], "{shown:?}");
        assert_ne!(to, *from, "{from} stands in the output");
        assert!((1_000_000..1 << 31).contains(&to), "{to}");
    }
    let short = alone.sequence(999_999);
    assert_eq!(short, 999_999, "six digits stay");
}

/// The page shows the table the code has.
#[test]
fn the_page_has_the_table_of_the_code() -> Result<(), TestError> {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/vcon.md");
    let table = header_table();
    assert!(
        std::fs::read_to_string(page)?.contains(&table),
        "\"What redaction keeps\" in docs/vcon.md is not the table of the code. Put this one \
         there:\n{table}"
    );
    Ok(())
}
