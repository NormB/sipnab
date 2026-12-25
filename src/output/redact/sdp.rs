// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Redaction of an SDP body, line by line.
//!
//! The media, the codecs, the directions, the ports and the structure stay.
//! Names, addresses, identifiers and free text become tokens. A key
//! (`a=crypto`, `k=`, `a=ice-pwd`) is removed: no token of it helps anybody.

use super::allow::{self, Keep};
use super::{Redactor, WITHHELD};

/// Media of an `m=` line.
const MEDIA: &[&str] = &["audio", "video", "text", "application", "message", "image"];

/// Transport protocols of an `m=` line.
const PROTOCOLS: &[&str] = &[
    "RTP/AVP",
    "RTP/AVPF",
    "RTP/SAVP",
    "RTP/SAVPF",
    "UDP/TLS/RTP/SAVP",
    "UDP/TLS/RTP/SAVPF",
    "TCP/RTP/AVP",
    "TCP/TLS/RTP/SAVP",
    "TCP/TLS/RTP/SAVPF",
    "UDP/DTLS/SCTP",
    "TCP/DTLS/SCTP",
    "DTLS/SCTP",
    "TCP/MSRP",
    "TCP/TLS/MSRP",
    "TCP/BFCP",
    "TCP/TLS/BFCP",
    "UDP/BFCP",
    "udptl",
    "UDPTL",
    "TCP",
    "UDP",
    "udp",
];

/// Formats of an `m=` line that are not payload type numbers.
const FORMATS: &[&str] = &["t38", "webrtc-datachannel", "*"];

/// Codec names.
pub(crate) const CODECS: &[&str] = &[
    "PCMU",
    "PCMA",
    "G722",
    "G7221",
    "G723",
    "G726-16",
    "G726-24",
    "G726-32",
    "G726-40",
    "AAL2-G726-16",
    "AAL2-G726-24",
    "AAL2-G726-32",
    "AAL2-G726-40",
    "G728",
    "G729",
    "G729A",
    "G729B",
    "G729D",
    "G729E",
    "G7291",
    "G719",
    "GSM",
    "GSM-EFR",
    "GSM-HR-08",
    "AMR",
    "AMR-WB",
    "AMR-WB+",
    "EVS",
    "EVRC",
    "EVRC0",
    "EVRC1",
    "EVRCB",
    "EVRCWB",
    "iLBC",
    "iSAC",
    "opus",
    "speex",
    "SILK",
    "SIREN7",
    "SIREN14",
    "LPC",
    "L8",
    "L16",
    "L24",
    "DVI4",
    "VDVI",
    "QCELP",
    "MPA",
    "CN",
    "telephone-event",
    "tone",
    "red",
    "ulpfec",
    "flexfec-03",
    "rtx",
    "parityfec",
    "raptorfec",
    "BV16",
    "BV32",
    "CLEARMODE",
    "X-CCD",
    "x-ulaw",
    "x-alaw",
    "H261",
    "H263",
    "H263-1998",
    "H263-2000",
    "H264",
    "H264-SVC",
    "H265",
    "VP8",
    "VP9",
    "AV1",
    "JPEG",
    "MPV",
    "MP4V-ES",
    "MP4A-LATM",
    "mpeg4-generic",
    "theora",
    "t140",
    "vorbis",
];

/// Attributes that stay with no value, or with a value named here.
const ATTRIBUTES: &[(&str, Attribute)] = &[
    ("sendrecv", Attribute::Flag),
    ("sendonly", Attribute::Flag),
    ("recvonly", Attribute::Flag),
    ("inactive", Attribute::Flag),
    ("rtcp-mux", Attribute::Flag),
    ("rtcp-mux-only", Attribute::Flag),
    ("rtcp-rsize", Attribute::Flag),
    ("ice-lite", Attribute::Flag),
    ("ice-mismatch", Attribute::Flag),
    ("end-of-candidates", Attribute::Flag),
    ("extmap-allow-mixed", Attribute::Flag),
    ("bundle-only", Attribute::Flag),
    ("ptime", Attribute::One(Keep::Number)),
    ("minptime", Attribute::One(Keep::Number)),
    ("maxptime", Attribute::One(Keep::Number)),
    ("framerate", Attribute::One(Keep::Decimal)),
    (
        "setup",
        Attribute::One(Keep::Word(&["active", "passive", "actpass", "holdconn"])),
    ),
    (
        "connection",
        Attribute::One(Keep::Word(&["new", "existing"])),
    ),
    (
        "direction",
        Attribute::One(Keep::Word(&["active", "passive", "both"])),
    ),
    (
        "content",
        Attribute::One(Keep::Word(&["main", "alt", "slides", "speaker", "sl"])),
    ),
    // The stream's name in SIPREC metadata, which has the same token there.
    ("label", Attribute::One(Keep::Tag)),
    ("sctp-port", Attribute::One(Keep::Number)),
    ("max-message-size", Attribute::One(Keep::Number)),
    ("T38FaxVersion", Attribute::One(Keep::Number)),
    ("T38MaxBitRate", Attribute::One(Keep::Number)),
    ("T38FaxMaxBuffer", Attribute::One(Keep::Number)),
    ("T38FaxMaxDatagram", Attribute::One(Keep::Number)),
    ("T38FaxFillBitRemoval", Attribute::One(Keep::Number)),
    ("T38FaxTranscodingMMR", Attribute::One(Keep::Number)),
    ("T38FaxTranscodingJBIG", Attribute::One(Keep::Number)),
    (
        "T38FaxRateManagement",
        Attribute::One(Keep::Word(&["transferredTCF", "localTCF"])),
    ),
    (
        "T38FaxUdpEC",
        Attribute::One(Keep::Word(&["t38UDPRedundancy", "t38UDPFEC", "t38UDPNoEC"])),
    ),
    ("mid", Attribute::Words(MID_WORDS)),
    ("group", Attribute::Group),
    (
        "ice-options",
        Attribute::Words(&["trickle", "ice2", "rtp+ecn"]),
    ),
    ("silenceSupp", Attribute::Words(&["on", "off", "-"])),
    (
        "rtcp-fb",
        Attribute::Words(&[
            "*",
            "nack",
            "pli",
            "sli",
            "rpsi",
            "ack",
            "ccm",
            "fir",
            "tmmbr",
            "tstr",
            "vbcm",
            "goog-remb",
            "transport-cc",
            "trr-int",
            "app",
        ]),
    ),
    (
        "rtcp-xr",
        Attribute::Words(&[
            "voip-metrics",
            "stat-summary=loss,dup,jitt,TTL",
            "rcvr-rtt=all:10000",
            "pkt-loss-rle",
            "pkt-dup-rle",
            "pkt-rcpt-times",
        ]),
    ),
    ("curr", Attribute::Words(PRECONDITION)),
    ("des", Attribute::Words(PRECONDITION)),
    ("conf", Attribute::Words(PRECONDITION)),
    ("rtpmap", Attribute::Rtpmap),
    ("fmtp", Attribute::Fmtp),
    ("rtcp", Attribute::Rtcp),
    ("extmap", Attribute::Extmap),
    ("candidate", Attribute::Candidate),
    ("ssrc", Attribute::Ssrc),
    ("fingerprint", Attribute::Fingerprint),
    ("crypto", Attribute::Key),
    ("ice-pwd", Attribute::Key),
    ("key-mgmt", Attribute::Key),
];

/// `mid` values and `group` semantics.
const MID_WORDS: &[&str] = &[
    "BUNDLE", "LS", "FID", "DUP", "FEC", "ANAT", "audio", "video", "data", "text",
];

/// Words of the RFC 3312 precondition attributes.
const PRECONDITION: &[&str] = &[
    "qos",
    "sec",
    "local",
    "remote",
    "e2e",
    "none",
    "send",
    "recv",
    "sendrecv",
    "mandatory",
    "optional",
    "failure",
    "unknown",
];

/// RTP header extensions whose name stays.
const EXTENSIONS: &[&str] = &[
    "urn:ietf:params:rtp-hdrext:ssrc-audio-level",
    "urn:ietf:params:rtp-hdrext:csrc-audio-level",
    "urn:ietf:params:rtp-hdrext:toffset",
    "urn:ietf:params:rtp-hdrext:ntp-64",
    "urn:ietf:params:rtp-hdrext:sdes:mid",
    "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
    "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
    "urn:3gpp:video-orientation",
    "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
];

/// Format parameters whose numbers and short words stay.
const FORMAT_PARAMS: &[&str] = &[
    "annexa",
    "annexb",
    "bitrate",
    "cbr",
    "channels",
    "ch-aw-recv",
    "br",
    "bw",
    "crc",
    "hf-only",
    "interleaving",
    "max-br",
    "max-fr",
    "max-fs",
    "max-mbps",
    "max-red",
    "maxaveragebitrate",
    "maxplaybackrate",
    "minptime",
    "mode",
    "mode-change-capability",
    "mode-change-neighbor",
    "mode-change-period",
    "mode-set",
    "octet-align",
    "packetization-mode",
    "level-asymmetry-allowed",
    "ptime",
    "maxptime",
    "robust-sorting",
    "sprop-maxcapturerate",
    "sprop-stereo",
    "stereo",
    "usedtx",
    "useinbandfec",
    "vad",
    "apt",
    "rtx-time",
    "profile",
    "level",
    "QCIF",
    "CIF",
    "dtx",
    "dtx-recv",
    "evs-mode-switch",
];

/// Words that are values of [`FORMAT_PARAMS`].
const FORMAT_WORDS: &[&str] = &[
    "yes", "no", "on", "off", "nb", "wb", "swb", "fb", "nb-wb", "nb-swb", "nb-fb",
];

/// How the value of one attribute is redacted.
#[derive(Debug, Clone, Copy)]
enum Attribute {
    /// It has none.
    Flag,
    /// One value.
    One(Keep),
    /// Words of the list and numbers of up to three digits.
    Words(&'static [&'static str]),
    /// `rtpmap`.
    Rtpmap,
    /// `fmtp`.
    Fmtp,
    /// `rtcp`: a port and an address.
    Rtcp,
    /// `extmap`.
    Extmap,
    /// An ICE candidate.
    Candidate,
    /// `group`: known words, and the numbers a `mid` of the body has.
    Group,
    /// `ssrc`: the number and the source attribute are replaced.
    Ssrc,
    /// `fingerprint`: the hash function stays.
    Fingerprint,
    /// A key: removed.
    Key,
}

impl Redactor<'_> {
    /// An SDP body with every line redacted.
    ///
    /// The version in `o=` is written as its distance from the first one of
    /// that origin in this run, so a new offer still shows as a new one
    /// and the number itself, which some phones derive from the account, does
    /// not leave.
    #[must_use]
    pub fn sdp(&self, body: &str) -> String {
        let ending = if body.contains("\r\n") { "\r\n" } else { "\n" };
        let declared = Declared::of(body);
        let mut out = String::with_capacity(body.len());
        for (i, line) in body.lines().enumerate() {
            if i > 0 {
                out.push_str(ending);
            }
            out.push_str(&self.sdp_line(line, &declared));
        }
        if body.ends_with('\n') {
            out.push_str(ending);
        }
        out
    }

    /// One line.
    fn sdp_line(&self, line: &str, declared: &Declared<'_>) -> String {
        let Some((kind, value)) = line.split_once('=') else {
            return self.token(line);
        };
        let value = value.trim();
        let redacted = match kind {
            "v" => self.value(Keep::Number, value),
            "o" => self.sdp_origin(value),
            "s" if value.is_empty() || value == "-" => value.to_owned(),
            "s" => self.identity(value),
            "c" => self.sdp_connection(value),
            "t" if value == "0 0" => value.to_owned(),
            "b" => match value.split_once(':') {
                Some((kind, rate)) => format!(
                    "{}:{}",
                    self.value(Keep::Word(&["AS", "CT", "TIAS", "RS", "RR"]), kind),
                    self.value(Keep::Number, rate)
                ),
                None => self.token(value),
            },
            "m" => self.sdp_media(value, declared),
            "k" => WITHHELD.to_owned(),
            "a" => self.sdp_attribute(value, declared),
            "i" | "u" | "e" | "p" | "t" | "r" | "z" => self.token(value),
            _ => return self.token(line),
        };
        format!("{kind}={redacted}")
    }

    /// `<username> <sess-id> <sess-version> <nettype> <addrtype> <address>`.
    fn sdp_origin(&self, value: &str) -> String {
        let fields: Vec<&str> = value.split_whitespace().collect();
        let [user, id, version, net, kind, address] = fields[..] else {
            return self.token(value);
        };
        let origin = format!("{user} {id} {address}");
        let version = match version.parse::<u64>() {
            Ok(version) => self.version_step(origin, version).to_string(),
            Err(_) => self.token(version),
        };
        format!(
            "{} {} {version} {} {} {}",
            if user == "-" {
                user.to_owned()
            } else {
                self.identity(user)
            },
            self.opaque(id),
            self.value(Keep::Word(&["IN"]), net),
            self.value(Keep::Word(&["IP4", "IP6"]), kind),
            self.host(address)
        )
    }

    /// `<nettype> <addrtype> <connection-address>`, with the `/ttl` and
    /// `/count` of a multicast address.
    fn sdp_connection(&self, value: &str) -> String {
        let fields: Vec<&str> = value.split_whitespace().collect();
        let [net, kind, address] = fields[..] else {
            return self.token(value);
        };
        let mut parts = address.split('/');
        let mut out = format!(
            "{} {} {}",
            self.value(Keep::Word(&["IN"]), net),
            self.value(Keep::Word(&["IP4", "IP6"]), kind),
            self.host(parts.next().unwrap_or_default())
        );
        for part in parts {
            out.push('/');
            out.push_str(&self.short_number(part));
        }
        out
    }

    /// `<media> <port>[/<count>] <proto> <fmt> ...`.
    fn sdp_media(&self, value: &str, declared: &Declared<'_>) -> String {
        let mut fields = value.split_whitespace();
        let media = self.value(Keep::Word(MEDIA), fields.next().unwrap_or_default());
        let port = fields
            .next()
            .unwrap_or_default()
            .split('/')
            .map(|n| self.port(n))
            .collect::<Vec<_>>()
            .join("/");
        let protocol = self.value(Keep::Word(PROTOCOLS), fields.next().unwrap_or_default());
        let mut out = format!("{media} {port} {protocol}");
        for format in fields {
            out.push(' ');
            out.push_str(&if declared.payload(format) {
                format.to_owned()
            } else {
                self.value(Keep::Word(FORMATS), format)
            });
        }
        out
    }

    /// `text` when it is a port number.
    fn port(&self, text: &str) -> String {
        match text.parse::<u16>() {
            Ok(port) => port.to_string(),
            Err(_) => self.token(text),
        }
    }

    /// `text` when it is a number of up to three digits.
    fn short_number(&self, text: &str) -> String {
        self.number_or_word(text, &[])
    }

    /// `text` when it is a number of up to three digits or in `words`.
    fn number_or_word(&self, text: &str, words: &'static [&'static str]) -> String {
        if text.len() <= 3 && text.bytes().all(|b| b.is_ascii_digit()) {
            return text.to_owned();
        }
        self.value(Keep::Word(words), text)
    }

    /// `name` or `name:value`.
    fn sdp_attribute(&self, value: &str, declared: &Declared<'_>) -> String {
        let (name, rest) = match value.split_once(':') {
            Some((name, rest)) => (name, Some(rest.trim())),
            None => (value, None),
        };
        let Some((name, rule)) = ATTRIBUTES
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        else {
            return self.token(value);
        };
        let Some(rest) = rest else {
            return (*name).to_owned();
        };
        let words = |text: &str, words| {
            text.split_whitespace()
                .map(|word| self.number_or_word(word, words))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let redacted = match rule {
            Attribute::Flag => self.token(rest),
            Attribute::One(keep) => self.value(*keep, rest),
            Attribute::Words(known) => words(rest, known),
            Attribute::Group => rest
                .split_whitespace()
                .map(|word| {
                    if declared.mids.contains(&word) {
                        self.number_or_word(word, MID_WORDS)
                    } else {
                        self.value(Keep::Word(MID_WORDS), word)
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
            Attribute::Rtpmap => self.rtpmap(rest),
            Attribute::Fmtp => self.fmtp(rest),
            Attribute::Rtcp => {
                let (port, address) = rest.split_once(' ').unwrap_or((rest, ""));
                format!("{} {}", self.port(port), self.sdp_connection(address))
                    .trim_end()
                    .to_owned()
            }
            Attribute::Extmap => {
                let mut fields = rest.split_whitespace();
                let id = fields.next().unwrap_or_default();
                let (id, direction) = id.split_once('/').unwrap_or((id, ""));
                let mut out = self.short_number(id);
                if !direction.is_empty() {
                    out.push('/');
                    out.push_str(&self.value(
                        Keep::Word(&["sendrecv", "sendonly", "recvonly", "inactive"]),
                        direction,
                    ));
                }
                for field in fields {
                    out.push(' ');
                    out.push_str(&self.value(Keep::Word(EXTENSIONS), field));
                }
                out
            }
            Attribute::Candidate => self.candidate(rest),
            Attribute::Ssrc => {
                let (number, source) = rest.split_once(' ').unwrap_or((rest, ""));
                format!("{} {}", self.ssrc(number), self.token(source))
                    .trim_end()
                    .to_owned()
            }
            Attribute::Fingerprint => {
                let (hash, value) = rest.split_once(' ').unwrap_or((rest, ""));
                format!(
                    "{} {}",
                    self.value(
                        Keep::Word(&["sha-1", "sha-224", "sha-256", "sha-384", "sha-512", "md5"]),
                        hash
                    ),
                    self.token(value.trim())
                )
            }
            Attribute::Key => WITHHELD.to_owned(),
        };
        format!("{name}:{redacted}")
    }

    /// `<payload type> <codec>/<rate>[/<channels>]`.
    fn rtpmap(&self, value: &str) -> String {
        let (number, codec) = value.split_once(' ').unwrap_or((value, ""));
        let mut parts = codec.trim().split('/');
        let mut out = format!(
            "{} {}",
            self.short_number(number),
            self.value(Keep::Word(CODECS), parts.next().unwrap_or_default())
        );
        for part in parts {
            out.push('/');
            out.push_str(&self.value(Keep::Number, part));
        }
        out
    }

    /// `<format> <name>=<value>;...`, or a bare list as `0-16`.
    fn fmtp(&self, value: &str) -> String {
        let (format, params) = value.split_once(' ').unwrap_or((value, ""));
        let params = params
            .split(';')
            .map(|param| {
                let param = param.trim();
                let Some((name, value)) = param.split_once('=') else {
                    return if short_list(param) {
                        param.to_owned()
                    } else {
                        self.token(param)
                    };
                };
                let Some(name) = allow::word(FORMAT_PARAMS, name.trim()) else {
                    return self.token(param);
                };
                let value = value.trim();
                let kept = short_list(value)
                    || (value.len() <= 6 && value.bytes().all(|b| b.is_ascii_digit()));
                if kept {
                    format!("{name}={value}")
                } else {
                    format!("{name}={}", self.value(Keep::Word(FORMAT_WORDS), value))
                }
            })
            .collect::<Vec<_>>()
            .join(";");
        format!("{} {params}", self.number_or_word(format, FORMATS))
            .trim_end()
            .to_owned()
    }

    /// `<foundation> <component> <transport> <priority> <address> <port>
    /// typ <type> [raddr <address>] [rport <port>] [<name> <value>]...`.
    fn candidate(&self, value: &str) -> String {
        let fields: Vec<&str> = value.split_whitespace().collect();
        let [
            foundation,
            component,
            transport,
            priority,
            address,
            port,
            rest @ ..,
        ] = &fields[..]
        else {
            return self.token(value);
        };
        let mut out = format!(
            "{} {} {} {} {} {}",
            self.token(foundation),
            self.short_number(component),
            self.value(Keep::Word(&["UDP", "TCP"]), transport),
            self.token(priority),
            self.host(address),
            self.port(port)
        );
        for pair in rest.chunks(2) {
            let [name, value] = pair else {
                out.push(' ');
                out.push_str(&self.token(pair[0]));
                break;
            };
            let redacted = match *name {
                "typ" => self.value(Keep::Word(&["host", "srflx", "prflx", "relay"]), value),
                "raddr" => self.host(value),
                "rport" => self.port(value),
                "tcptype" => self.value(Keep::Word(&["active", "passive", "so"]), value),
                "generation" | "network-id" | "network-cost" => self.short_number(value),
                _ => {
                    out.push(' ');
                    out.push_str(&self.token(&format!("{name} {value}")));
                    continue;
                }
            };
            out.push_str(&format!(" {name} {redacted}"));
        }
        out
    }
}

/// The attributes that have a rule, for a test that has to reach every one.
#[cfg(test)]
pub(super) fn attribute_names() -> impl Iterator<Item = &'static str> {
    ATTRIBUTES.iter().map(|(name, _)| *name)
}

/// The numbers a body gives a meaning to. A list of other numbers in an `m=`
/// or `a=group` line could spell a telephone number.
struct Declared<'a> {
    /// The payload types with an `rtpmap`.
    payloads: Vec<&'a str>,
    /// The media identifications.
    mids: Vec<&'a str>,
}

impl<'a> Declared<'a> {
    /// The numbers that `body` declares.
    fn of(body: &'a str) -> Self {
        let values = |name: &'static str| {
            body.lines()
                .filter_map(move |line| line.strip_prefix(name))
                .filter_map(|value| value.split_whitespace().next())
                .collect()
        };
        Self {
            payloads: values("a=rtpmap:"),
            mids: values("a=mid:"),
        }
    }

    /// Whether `format` is a payload type with a fixed meaning (RFC 3551, up
    /// to 34) or one this body declares.
    fn payload(&self, format: &str) -> bool {
        format
            .parse::<u8>()
            .is_ok_and(|n| n <= 34 || (n < 128 && self.payloads.contains(&format)))
    }
}

/// Whether `text` is numbers up to 255 that rise, between commas and with at
/// most one hyphen in each part, as in the events `0-15,66` or a mode set.
/// Numbers in another order could spell a telephone number.
fn short_list(text: &str) -> bool {
    let mut least = 0;
    text.split(',').all(|part| {
        part.splitn(2, '-').all(|number| {
            let rises = number
                .parse::<u8>()
                .ok()
                .filter(|n| u16::from(*n) >= least && number.len() == n.to_string().len());
            least = rises.map_or(least, |n| u16::from(n) + 1);
            rises.is_some()
        })
    })
}
