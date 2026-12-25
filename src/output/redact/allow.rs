// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What may stay in a redacted SIP message: the allowlist.
//!
//! Redaction keeps a value only when this file names it. A header, a
//! parameter, a word or a media type that is not here is replaced or removed,
//! so one that nobody has heard of is redacted too. A word that stays is
//! written from the table and not from the message, so the message cannot
//! choose what it looks like.
//!
//! To let something stay, add it here. The table of `docs/vcon.md` ("What
//! redaction keeps") is generated from [`HEADERS`] by [`header_table`], and
//! a test fails while the page has another one.

/// What may stay of one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Keep {
    /// Nothing: a token takes its place.
    Nothing,
    /// A number of at most six digits: a length, a time in seconds.
    Number,
    /// A number of at most three digits: a hop limit, a time to live.
    Count,
    /// A port number.
    Port,
    /// A sequence number ([`super::Redactor::sequence`]).
    Sequence,
    /// A short decimal, such as a `q` value.
    Decimal,
    /// A `History-Info` index of up to three levels, such as `1.2.1`.
    Index,
    /// One of these words.
    Word(&'static [&'static str]),
    /// A reason text, when it is a standard one ([`PHRASES`]).
    Phrase,
    /// A product name, when it is one of [`PRODUCTS`].
    Product,
    /// The port; the host is replaced.
    Host,
    /// The `@`; both sides are replaced.
    CallId,
    /// Nothing; an identity token takes its place.
    Identity,
    /// Nothing; the operator name is replaced, except `void`.
    Operator,
    /// Nothing; equal tags and branches stay equal.
    Tag,
    /// The `z9hG4bK` cookie; the rest is replaced.
    Branch,
    /// The nil UUID; any other is replaced.
    SessionId,
}

/// The parameters that stay, each with what stays of its value. A parameter
/// not in the list is replaced whole, with its name.
pub(crate) type Params = &'static [(&'static str, Keep)];

/// How one header's values are redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderRule {
    /// The header is removed: it carries a credential.
    Remove,
    /// One value.
    One(Keep),
    /// Values separated by commas, each with parameters.
    List(Keep, Params),
    /// Parameters separated by semicolons and no value before them.
    Params(Params),
    /// Names and URIs separated by commas, each with parameters.
    Addresses(Params),
    /// `Via`.
    Via,
    /// `P-Charging-Vector`.
    ChargingVector,
    /// `CSeq` and `RAck`: numbers and a method.
    CSeq,
    /// `Warning`: a code, a host and a text.
    Warning,
    /// `Retry-After`: a number, a comment and parameters.
    RetryAfter,
    /// `Date`, when it is one.
    Date,
}

/// The name a header that sipnab does not know is written under.
pub const UNKNOWN_HEADER: &str = "X-Redacted";

/// Nothing stays of the value.
const HIDE: HeaderRule = HeaderRule::One(Keep::Nothing);
/// A number stays.
const NUMBER: HeaderRule = HeaderRule::One(Keep::Number);
/// A list of media types.
const MEDIA_TYPE: HeaderRule = HeaderRule::List(Keep::Word(MEDIA_TYPES), MEDIA_PARAMS);
/// A Call-ID with the tags of its dialog.
const DIALOG: HeaderRule = HeaderRule::List(
    Keep::CallId,
    &[
        ("to-tag", Keep::Tag),
        ("from-tag", Keep::Tag),
        ("local-tag", Keep::Tag),
        ("remote-tag", Keep::Tag),
        ("early-only", Keep::Nothing),
    ],
);

/// Every header that keeps its name, with what stays of its values.
///
/// The names are those of the IANA SIP header field registry and the
/// unregistered ones that carriers and vendors use widely. A header outside
/// it is written under [`UNKNOWN_HEADER`] with name and value replaced.
pub(crate) const HEADERS: &[(&str, HeaderRule)] = &[
    ("Accept", MEDIA_TYPE),
    ("Accept-Contact", ADDRESSES),
    (
        "Accept-Encoding",
        HeaderRule::List(Keep::Word(ENCODINGS), Q),
    ),
    ("Accept-Language", HIDE),
    ("Accept-Resource-Priority", HIDE),
    ("Additional-Identity", HIDE),
    ("Alert-Info", ADDRESSES),
    ("Allow", HeaderRule::List(Keep::Word(METHODS), &[])),
    ("Allow-Events", EVENT),
    (
        "Answer-Mode",
        HeaderRule::List(Keep::Word(ANSWER_MODES), &[("require", Keep::Nothing)]),
    ),
    ("Attestation-Info", HIDE),
    ("Authentication-Info", HeaderRule::Remove),
    ("Authorization", HeaderRule::Remove),
    ("Call-ID", HeaderRule::One(Keep::CallId)),
    ("Call-Info", ADDRESSES),
    ("Cellular-Network-Info", HIDE),
    ("Contact", ADDRESSES),
    (
        "Content-Disposition",
        HeaderRule::List(
            Keep::Word(DISPOSITIONS),
            &[("handling", Keep::Word(&["required", "optional"]))],
        ),
    ),
    (
        "Content-Encoding",
        HeaderRule::List(Keep::Word(ENCODINGS), &[]),
    ),
    ("Content-ID", HIDE),
    ("Content-Language", HIDE),
    ("Content-Length", NUMBER),
    ("Content-Type", MEDIA_TYPE),
    ("CSeq", HeaderRule::CSeq),
    ("Date", HeaderRule::Date),
    ("DC-Info", HIDE),
    ("Diversion", ADDRESSES),
    ("Encryption", HIDE),
    ("Error-Info", ADDRESSES),
    ("Event", EVENT),
    ("Expires", NUMBER),
    ("Feature-Caps", HIDE),
    ("Flow-Timer", NUMBER),
    ("From", ADDRESSES),
    ("Geolocation", HIDE),
    ("Geolocation-Error", HIDE),
    (
        "Geolocation-Routing",
        HeaderRule::One(Keep::Word(&["yes", "no"])),
    ),
    ("Hide", HIDE),
    ("History-Info", ADDRESSES),
    ("Identity", HIDE),
    ("Identity-Info", HIDE),
    ("In-Reply-To", HeaderRule::List(Keep::CallId, &[])),
    (
        "Info-Package",
        HeaderRule::List(Keep::Word(INFO_PACKAGES), &[]),
    ),
    ("Join", DIALOG),
    ("Max-Breadth", NUMBER),
    ("Max-Forwards", HeaderRule::One(Keep::Count)),
    ("MIME-Version", HeaderRule::One(Keep::Word(&["1.0"]))),
    ("Min-Expires", NUMBER),
    ("Min-SE", HeaderRule::List(Keep::Number, &[])),
    ("Organization", HIDE),
    ("Origination-Id", HIDE),
    ("P-Access-Network-Info", HIDE),
    (
        "P-Answer-State",
        HeaderRule::List(Keep::Word(&["Confirmed", "Unconfirmed"]), &[]),
    ),
    ("P-Asserted-Identity", ADDRESSES),
    ("P-Asserted-Service", HIDE),
    ("P-Associated-URI", ADDRESSES),
    ("P-Called-Party-ID", ADDRESSES),
    (
        "P-Charging-Function-Addresses",
        HeaderRule::Params(&[
            ("ccf", Keep::Host),
            ("ecf", Keep::Host),
            ("ccf-2", Keep::Host),
            ("ecf-2", Keep::Host),
        ]),
    ),
    ("P-Charging-Vector", HeaderRule::ChargingVector),
    ("P-DCS-Billing-Info", HIDE),
    ("P-DCS-LAES", HIDE),
    ("P-DCS-OSPS", HIDE),
    ("P-DCS-Redirect", HIDE),
    ("P-DCS-Trace-Party-ID", HIDE),
    (
        "P-Early-Media",
        HeaderRule::List(
            Keep::Word(&[
                "supported",
                "sendrecv",
                "sendonly",
                "recvonly",
                "inactive",
                "gated",
            ]),
            &[],
        ),
    ),
    ("P-Media-Authorization", HeaderRule::Remove),
    ("P-Preferred-Identity", ADDRESSES),
    ("P-Preferred-Service", HIDE),
    ("P-Private-Network-Indication", HIDE),
    ("P-Profile-Key", HIDE),
    ("P-Refused-URI-List", HIDE),
    ("P-Served-User", ADDRESSES),
    ("P-User-Database", HIDE),
    (
        "P-Visited-Network-ID",
        HeaderRule::List(Keep::Operator, &[]),
    ),
    ("Path", ADDRESSES),
    ("Permission-Missing", HIDE),
    ("Policy-Contact", HIDE),
    ("Policy-ID", HIDE),
    (
        "Priority",
        HeaderRule::One(Keep::Word(&[
            "emergency",
            "urgent",
            "normal",
            "non-urgent",
            "psap-callback",
        ])),
    ),
    ("Priority-Share", HIDE),
    ("Priority-Verstat", HIDE),
    (
        "Priv-Answer-Mode",
        HeaderRule::List(Keep::Word(ANSWER_MODES), &[("require", Keep::Nothing)]),
    ),
    (
        "Privacy",
        HeaderRule::Params(&[
            ("header", Keep::Nothing),
            ("session", Keep::Nothing),
            ("user", Keep::Nothing),
            ("none", Keep::Nothing),
            ("critical", Keep::Nothing),
            ("id", Keep::Nothing),
            ("history", Keep::Nothing),
            ("off", Keep::Nothing),
            ("full", Keep::Nothing),
        ]),
    ),
    ("Proxy-Authenticate", HeaderRule::Remove),
    ("Proxy-Authentication-Info", HeaderRule::Remove),
    ("Proxy-Authorization", HeaderRule::Remove),
    ("Proxy-Require", OPTIONS),
    ("RAck", HeaderRule::CSeq),
    (
        "Reason",
        HeaderRule::List(
            Keep::Word(REASON_PROTOCOLS),
            &[
                ("cause", Keep::Number),
                ("text", Keep::Phrase),
                ("location", Keep::Word(CAUSE_LOCATIONS)),
            ],
        ),
    ),
    ("Reason-Phrase", HIDE),
    ("Record-Route", ADDRESSES),
    (
        "Recv-Info",
        HeaderRule::List(Keep::Word(INFO_PACKAGES), &[]),
    ),
    ("Refer-Events-At", HIDE),
    (
        "Refer-Sub",
        HeaderRule::List(Keep::Word(&["true", "false"]), &[]),
    ),
    ("Refer-To", ADDRESSES),
    ("Referred-By", ADDRESSES),
    ("Reject-Contact", ADDRESSES),
    ("Relayed-Charge", HIDE),
    ("Remote-Party-ID", ADDRESSES),
    ("Replaces", DIALOG),
    ("Reply-To", ADDRESSES),
    (
        "Request-Disposition",
        HeaderRule::List(
            Keep::Word(&[
                "proxy",
                "redirect",
                "cancel",
                "no-cancel",
                "fork",
                "no-fork",
                "recurse",
                "no-recurse",
                "parallel",
                "sequential",
                "queue",
                "no-queue",
            ]),
            &[],
        ),
    ),
    ("Require", OPTIONS),
    ("Resource-Priority", HIDE),
    ("Resource-Share", HIDE),
    ("Response-Key", HIDE),
    ("Response-Source", HIDE),
    ("Restoration-Info", HIDE),
    ("Retry-After", HeaderRule::RetryAfter),
    ("Route", ADDRESSES),
    ("RSeq", HeaderRule::One(Keep::Sequence)),
    ("Security-Client", HIDE),
    ("Security-Server", HIDE),
    ("Security-Verify", HIDE),
    ("Server", HeaderRule::One(Keep::Product)),
    ("Service-Interact-Info", HIDE),
    ("Service-Route", ADDRESSES),
    (
        "Session-Expires",
        HeaderRule::List(Keep::Number, &[("refresher", Keep::Word(&["uac", "uas"]))]),
    ),
    (
        "Session-ID",
        HeaderRule::List(
            Keep::SessionId,
            &[("remote", Keep::SessionId), ("logme", Keep::Nothing)],
        ),
    ),
    ("SIP-ETag", HeaderRule::One(Keep::Tag)),
    ("SIP-If-Match", HeaderRule::One(Keep::Tag)),
    ("Subject", HIDE),
    (
        "Subscription-State",
        HeaderRule::List(
            Keep::Word(&["active", "pending", "terminated"]),
            &[
                ("expires", Keep::Number),
                ("retry-after", Keep::Number),
                (
                    "reason",
                    Keep::Word(&[
                        "deactivated",
                        "probation",
                        "rejected",
                        "timeout",
                        "giveup",
                        "noresource",
                        "invariant",
                    ]),
                ),
            ],
        ),
    ),
    ("Supported", OPTIONS),
    ("Suppress-If-Match", HeaderRule::One(Keep::Tag)),
    ("Target-Dialog", DIALOG),
    ("Timestamp", HIDE),
    ("To", ADDRESSES),
    ("Trigger-Consent", HIDE),
    ("Unsupported", OPTIONS),
    ("User-Agent", HeaderRule::One(Keep::Product)),
    ("User-to-User", HIDE),
    ("Via", HeaderRule::Via),
    ("Warning", HeaderRule::Warning),
    ("WWW-Authenticate", HeaderRule::Remove),
];

/// Names and URIs.
const ADDRESSES: HeaderRule = HeaderRule::Addresses(ADDRESS_PARAMS);
/// A list of option tags.
const OPTIONS: HeaderRule = HeaderRule::List(Keep::Word(OPTION_TAGS), &[]);
/// The preference of a value.
const Q: Params = &[("q", Keep::Decimal)];
/// Event packages.
const EVENT: HeaderRule = HeaderRule::List(
    Keep::Word(EVENT_PACKAGES),
    &[
        ("id", Keep::Tag),
        ("call-id", Keep::CallId),
        ("to-tag", Keep::Tag),
        ("from-tag", Keep::Tag),
        ("include-session-description", Keep::Nothing),
    ],
);

/// The rule of the header `name`, long or compact, in any case, and the
/// spelling it is written in. `None` for one outside [`HEADERS`].
pub(crate) fn header(name: &str) -> Option<(&'static str, HeaderRule)> {
    let long = crate::sip::parser::expand_compact_header(name.trim());
    HEADERS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(&long))
        .copied()
}

/// `text` as `words` spells it, or `None` for a word outside it.
pub(crate) fn word(words: &'static [&'static str], text: &str) -> Option<&'static str> {
    words
        .iter()
        .find(|known| known.eq_ignore_ascii_case(text))
        .copied()
}

/// Request methods.
pub(crate) const METHODS: &[&str] = &[
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "REGISTER",
    "OPTIONS",
    "PRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "PUBLISH",
    "INFO",
    "REFER",
    "MESSAGE",
    "UPDATE",
    "KDMQ",
];

/// Transports of a `Via`.
pub(crate) const TRANSPORTS: &[&str] = &[
    "UDP", "TCP", "TLS", "SCTP", "TLS-SCTP", "WS", "WSS", "DTLS-UDP",
];

/// Values of the `transport` parameter of a URI.
const URI_TRANSPORTS: &[&str] = &["udp", "tcp", "tls", "sctp", "ws", "wss"];

/// URI schemes whose name stays when the rest of the URI is replaced.
pub(crate) const URI_SCHEMES: &[&str] = &[
    "http", "https", "ws", "wss", "urn", "mailto", "cid", "im", "xmpp", "data", "geo",
];

/// Verdicts of the `verstat` parameter (ATIS-1000074).
pub(crate) const VERSTAT: &[&str] = &[
    "TN-Validation-Passed",
    "TN-Validation-Failed",
    "No-TN-Validation",
    "TN-Validation-Passed-A",
    "TN-Validation-Passed-B",
    "TN-Validation-Passed-C",
    "TN-Validation-Failed-A",
    "TN-Validation-Failed-B",
    "TN-Validation-Failed-C",
];

/// Parameters of a `tel` URI, and of the user part of a `sip` one.
pub(crate) const TEL_PARAMS: Params = &[
    ("phone-context", Keep::Host),
    ("ext", Keep::Identity),
    ("isub", Keep::Identity),
    ("rn", Keep::Identity),
    ("cic", Keep::Identity),
    ("npdi", Keep::Nothing),
    ("rn-context", Keep::Host),
    ("cic-context", Keep::Host),
    ("cpc", Keep::Word(CALLING_PARTY)),
    ("oli", Keep::Number),
    ("verstat", Keep::Word(VERSTAT)),
];

/// Calling party categories.
const CALLING_PARTY: &[&str] = &[
    "ordinary",
    "test",
    "operator",
    "payphone",
    "unknown",
    "mobile-hplmn",
    "mobile-vplmn",
    "emergency",
    "priority",
    "prison",
    "hospital",
    "hotel",
    "police",
    "data",
];

/// Parameters of a `sip` or `sips` URI.
pub(crate) const URI_PARAMS: Params = &[
    ("transport", Keep::Word(URI_TRANSPORTS)),
    ("user", Keep::Word(&["phone", "ip", "dialstring"])),
    ("method", Keep::Word(METHODS)),
    ("ttl", Keep::Count),
    ("maddr", Keep::Host),
    ("lr", Keep::Word(&["on", "true", "yes"])),
    ("ob", Keep::Nothing),
    ("gr", Keep::Tag),
    ("comp", Keep::Word(&["sigcomp"])),
    ("cause", Keep::Number),
    ("cpc", Keep::Word(CALLING_PARTY)),
    ("verstat", Keep::Word(VERSTAT)),
    ("rn", Keep::Identity),
    ("npdi", Keep::Nothing),
    ("ftag", Keep::Tag),
    ("r2", Keep::Word(&["on"])),
    ("nat", Keep::Word(&["yes", "no"])),
    ("trunk-context", Keep::Host),
    ("tgrp", Keep::Identity),
    ("received", Keep::Host),
];

/// Parameters after a name and a URI, for every header of that form.
pub(crate) const ADDRESS_PARAMS: Params = &[
    ("tag", Keep::Tag),
    ("expires", Keep::Number),
    ("q", Keep::Decimal),
    ("reg-id", Keep::Number),
    ("+sip.instance", Keep::Tag),
    ("ob", Keep::Nothing),
    ("methods", Keep::Nothing),
    ("verstat", Keep::Word(VERSTAT)),
    // Diversion and Remote-Party-ID.
    (
        "reason",
        Keep::Word(&[
            "unknown",
            "user-busy",
            "no-answer",
            "unavailable",
            "unconditional",
            "time-of-day",
            "do-not-disturb",
            "deflection",
            "follow-me",
            "out-of-service",
            "away",
        ]),
    ),
    ("counter", Keep::Number),
    ("limit", Keep::Number),
    (
        "privacy",
        Keep::Word(&["full", "off", "name", "uri", "ipaddr"]),
    ),
    ("screen", Keep::Word(&["yes", "no"])),
    ("party", Keep::Word(&["calling", "called"])),
    ("id-type", Keep::Word(&["subscriber", "user", "term"])),
    // History-Info.
    ("index", Keep::Index),
    ("rc", Keep::Index),
    ("mp", Keep::Index),
    ("np", Keep::Index),
    // Alert-Info and Call-Info.
    (
        "purpose",
        Keep::Word(&[
            "icon",
            "info",
            "card",
            "token",
            "ccmp",
            "impp",
            "call-completion",
        ]),
    ),
    ("appearance-index", Keep::Number),
    ("delay", Keep::Number),
    // P-Served-User.
    ("sescase", Keep::Word(&["orig", "term", "orig-cdiv"])),
    ("regstate", Keep::Word(&["reg", "unreg"])),
    // Capabilities of RFC 3840, and the recording roles of RFC 7866.
    ("audio", Keep::Nothing),
    ("video", Keep::Nothing),
    ("text", Keep::Nothing),
    ("isfocus", Keep::Nothing),
    ("automata", Keep::Nothing),
    ("+sip.src", Keep::Nothing),
    ("+sip.srs", Keep::Nothing),
    ("+sip.ice", Keep::Nothing),
    ("+g.3gpp.smsip", Keep::Nothing),
    ("+g.3gpp.mid-call", Keep::Nothing),
    ("+g.3gpp.srvcc-alerting", Keep::Nothing),
    ("require", Keep::Nothing),
    ("explicit", Keep::Nothing),
];

/// Parameters of a `Via`.
pub(crate) const VIA_PARAMS: Params = &[
    ("branch", Keep::Branch),
    ("received", Keep::Host),
    ("rport", Keep::Port),
    ("maddr", Keep::Host),
    ("ttl", Keep::Count),
    ("alias", Keep::Nothing),
    ("keep", Keep::Count),
    ("comp", Keep::Word(&["sigcomp"])),
];

/// Parameters of a media type.
const MEDIA_PARAMS: Params = &[
    ("q", Keep::Decimal),
    (
        "charset",
        Keep::Word(&["utf-8", "us-ascii", "iso-8859-1", "iso-8859-15", "utf-16"]),
    ),
    ("boundary", Keep::Tag),
    (
        "version",
        Keep::Word(&["itu-t92+", "itu-t88", "ansi88", "ansi00", "1.0"]),
    ),
    (
        "base",
        Keep::Word(&[
            "itu-t92+", "itu-t88", "ansi88", "ansi00", "etsi121", "etsi356",
        ]),
    ),
    ("type", Keep::Word(MEDIA_TYPES)),
];

/// Content codings.
const ENCODINGS: &[&str] = &["gzip", "deflate", "compress", "identity", "*"];

/// `Answer-Mode` values.
const ANSWER_MODES: &[&str] = &["Manual", "Auto"];

/// `Content-Disposition` types.
const DISPOSITIONS: &[&str] = &[
    "session",
    "render",
    "icon",
    "alert",
    "signal",
    "early-session",
    "attachment",
    "inline",
    "info-package",
    "recording-session",
    "recipient-list",
    "by-reference",
    "aib",
];

/// `Info-Package` names.
const INFO_PACKAGES: &[&str] = &[
    "nil",
    "dtmf",
    "infoDtmf",
    "trickle-ice",
    "g.3gpp.ussd",
    "g.3gpp.mid-call",
    "g.3gpp.access-transfer-events",
    "g.3gpp.state-and-event-info",
];

/// Protocols of a `Reason`.
const REASON_PROTOCOLS: &[&str] = &["SIP", "Q.850", "Preemption", "STIR", "RELEASE_CAUSE"];

/// `location` values of a `Reason` (RFC 8606).
const CAUSE_LOCATIONS: &[&str] = &[
    "U", "LPN", "LN", "TN", "RLN", "RPN", "LOC-6", "INTL", "LOC-8", "LOC-9", "BI", "LOC-11",
    "LOC-12", "LOC-13", "LOC-14", "LOC-15",
];

/// Media types.
pub(crate) const MEDIA_TYPES: &[&str] = &[
    "*/*",
    "application/*",
    "application/sdp",
    "application/isup",
    "application/qsig",
    "application/dtmf",
    "application/dtmf-relay",
    "application/hook-flash",
    "application/pidf+xml",
    "application/pidf-diff+xml",
    "application/xpidf+xml",
    "application/cpim-pidf+xml",
    "application/rs-metadata",
    "application/rs-metadata+xml",
    "application/rs-metadata-request",
    "application/dialog-info+xml",
    "application/conference-info+xml",
    "application/reginfo+xml",
    "application/watcherinfo+xml",
    "application/resource-lists+xml",
    "application/rlmi+xml",
    "application/simple-message-summary",
    "application/media_control+xml",
    "application/trickle-ice-sdpfrag",
    "application/vq-rtcpxr",
    "application/vnd.3gpp.sms",
    "application/vnd.3gpp.ussd+xml",
    "application/vnd.3gpp.ims+xml",
    "application/vnd.3gpp.cw+xml",
    "application/EmergencyCallData.eCall.MSD",
    "application/EmergencyCallData.Control+xml",
    "application/json",
    "application/xml",
    "application/octet-stream",
    "message/cpim",
    "message/sip",
    "message/sipfrag",
    "multipart/mixed",
    "multipart/related",
    "multipart/alternative",
    "multipart/signed",
    "text/*",
    "text/plain",
    "text/html",
    "text/vcard",
    "text/x-vcard",
];

/// SIP option tags.
const OPTION_TAGS: &[&str] = &[
    "100rel",
    "199",
    "answermode",
    "early-session",
    "eventlist",
    "explicitsub",
    "from-change",
    "geolocation-http",
    "geolocation-sip",
    "gin",
    "gruu",
    "histinfo",
    "ice",
    "join",
    "multiple-refer",
    "norefersub",
    "nosub",
    "outbound",
    "path",
    "policy",
    "precondition",
    "pref",
    "privacy",
    "recipient-list-invite",
    "recipient-list-message",
    "recipient-list-subscribe",
    "record-aware",
    "replaces",
    "resource-priority",
    "sdp-anat",
    "sec-agree",
    "siprec",
    "tdialog",
    "timer",
    "trickle-ice",
    "uui",
];

/// Event packages.
const EVENT_PACKAGES: &[&str] = &[
    "presence",
    "presence.winfo",
    "dialog",
    "conference",
    "message-summary",
    "reg",
    "refer",
    "ua-profile",
    "vq-rtcpxr",
    "xcap-diff",
    "call-completion",
    "certificate",
    "conn-reuse",
    "consent-pending-additions",
    "credential",
    "http-monitor",
    "kpml",
    "load-control",
    "poc-settings",
    "spirits-INDPs",
    "spirits-user-prof",
    "as-feature-event",
    "call-info",
    "line-seize",
    "check-sync",
    "keep-alive",
    "talk",
    "hold",
];

/// Products a `User-Agent` or a `Server` may name. The version and all text
/// after the name are replaced: vendors write serial numbers and MAC
/// addresses there. The longest name that fits is the one kept.
pub(crate) const PRODUCTS: &[&str] = &[
    "3CXPhoneSystem",
    "3CXPhone",
    "Acme Packet",
    "Asterisk PBX",
    "Asterisk",
    "AudioCodes",
    "Avaya",
    "baresip",
    "Bria",
    "BroadWorks",
    "Cisco",
    "CommuniGatePro",
    "drachtio",
    "Digium",
    "FPBX",
    "FreePBX",
    "FreeSWITCH",
    "Fanvil",
    "Grandstream",
    "Gigaset",
    "Htek",
    "JsSIP",
    "Kamailio",
    "LiveKit",
    "Linksys",
    "Linphone",
    "MicroSIP",
    "Mitel",
    "Oracle",
    "OpenSIPS",
    "OpenSIPg",
    "OpenSER",
    "Panasonic",
    "PJSUA",
    "Polycom",
    "PolycomVVX",
    "PolycomSoundPointIP",
    "PortSIP",
    "Ribbon",
    "SIP.js",
    "SIPp",
    "sipexer",
    "sipnab",
    "sipsak",
    "snom",
    "Sonus",
    "Telephone",
    "Twilio",
    "Yate",
    "Yealink",
    "X-Lite",
    "Zoiper",
];

/// Reason texts that name no person and no system: the phrases of the SIP
/// response code registry, the causes of ITU-T Q.850, and those of widely
/// used software.
pub(crate) const PHRASES: &[&str] = &[
    // SIP response codes.
    "Trying",
    "Ringing",
    "Call Is Being Forwarded",
    "Queued",
    "Session Progress",
    "Early Dialog Terminated",
    "OK",
    "Accepted",
    "No Notification",
    "Multiple Choices",
    "Moved Permanently",
    "Moved Temporarily",
    "Use Proxy",
    "Alternative Service",
    "Bad Request",
    "Unauthorized",
    "Payment Required",
    "Forbidden",
    "Not Found",
    "Method Not Allowed",
    "Not Acceptable",
    "Proxy Authentication Required",
    "Request Timeout",
    "Gone",
    "Conditional Request Failed",
    "Request Entity Too Large",
    "Request-URI Too Long",
    "Request-URI Too Large",
    "Unsupported Media Type",
    "Unsupported URI Scheme",
    "Unknown Resource-Priority",
    "Bad Extension",
    "Extension Required",
    "Session Interval Too Small",
    "Interval Too Brief",
    "Bad Location Information",
    "Bad Alert Message",
    "Use Identity Header",
    "Provide Referrer Identity",
    "Flow Failed",
    "Anonymity Disallowed",
    "Bad Identity-Info",
    "Bad Identity Info",
    "Unsupported Certificate",
    "Unsupported Credential",
    "Invalid Identity Header",
    "First Hop Lacks Outbound Support",
    "Max-Breadth Exceeded",
    "Bad Info Package",
    "Consent Needed",
    "Temporarily Unavailable",
    "Temporarily not available",
    "Call/Transaction Does Not Exist",
    "Call Leg/Transaction Does Not Exist",
    "Loop Detected",
    "Too Many Hops",
    "Address Incomplete",
    "Ambiguous",
    "Busy Here",
    "Request Terminated",
    "Request Canceled",
    "Not Acceptable Here",
    "Bad Event",
    "Request Pending",
    "Undecipherable",
    "Security Agreement Required",
    "Server Internal Error",
    "Internal Server Error",
    "Not Implemented",
    "Bad Gateway",
    "Service Unavailable",
    "Server Time-out",
    "Server Timeout",
    "Gateway Time-out",
    "Gateway Timeout",
    "Version Not Supported",
    "Message Too Large",
    "Push Notification Service Not Supported",
    "Precondition Failure",
    "Busy Everywhere",
    "Decline",
    "Declined",
    "Does Not Exist Anywhere",
    "Unwanted",
    "Rejected",
    // ITU-T Q.850 causes.
    "Unallocated (unassigned) number",
    "Unallocated number",
    "Unassigned number",
    "No route to specified transit network",
    "No route to destination",
    "Send special information tone",
    "Misdialed trunk prefix",
    "Channel unacceptable",
    "Call awarded and being delivered in an established channel",
    "Preemption",
    "Preemption - circuit reserved for reuse",
    "Normal call clearing",
    "Normal Clearing",
    "User busy",
    "No user responding",
    "No answer from user (user alerted)",
    "No answer from user",
    "User alerting, no answer",
    "Subscriber absent",
    "Call rejected",
    "Number changed",
    "Redirection to new destination",
    "Exchange routing error",
    "Non-selected user clearing",
    "Destination out of order",
    "Invalid number format",
    "Invalid number format (address incomplete)",
    "Facility rejected",
    "Response to STATUS ENQUIRY",
    "Normal, unspecified",
    "Normal unspecified",
    "No circuit/channel available",
    "No circuit available",
    "Network out of order",
    "Temporary failure",
    "Switching equipment congestion",
    "Access information discarded",
    "Requested circuit/channel not available",
    "Precedence call blocked",
    "Resource unavailable, unspecified",
    "Resource unavailable",
    "Quality of Service not available",
    "Requested facility not subscribed",
    "Bearer capability not authorized",
    "Bearer capability not presently available",
    "Service or option not available, unspecified",
    "Bearer capability not implemented",
    "Channel type not implemented",
    "Requested facility not implemented",
    "Service or option not implemented, unspecified",
    "Invalid call reference value",
    "Incompatible destination",
    "Invalid transit network selection",
    "Invalid message, unspecified",
    "Mandatory information element is missing",
    "Message type non-existent or not implemented",
    "Information element non-existent or not implemented",
    "Invalid information element contents",
    "Message not compatible with call state",
    "Recovery on timer expiry",
    "Protocol error, unspecified",
    "Interworking, unspecified",
    // Widely used software.
    "Call completed elsewhere",
    "Answered elsewhere",
    "Picked off",
    "Session timeout",
    "Session timer expired",
    "User Hung Up",
    "User triggered",
    "Terminated",
    "Canceled",
    "Canceled",
    "No Matching Transaction",
    "Unsupported Media",
    "Incompatible media format",
    "Insufficient bandwidth",
    "Media type not available",
    "Session description parameter not understood",
    "Miscellaneous warning",
    "Attribute not understood",
    "Incompatible network protocol",
    "Incompatible network address formats",
    "Incompatible transport protocol",
    "Incompatible bandwidth units",
    "Multicast not available",
    "Unicast not available",
];

impl Keep {
    /// What stays, as the documentation says it.
    fn stays(self) -> &'static str {
        match self {
            Self::Nothing | Self::Identity | Self::Operator | Self::Tag => "Which values are equal",
            Self::Number => "The number, up to six digits",
            Self::Count => "The number, up to three digits",
            Self::Port => "The port",
            Self::Sequence => "The number up to six digits, and the steps of a longer one",
            Self::Decimal => "The value",
            Self::Index => "The index",
            Self::Word(_) => "Words sipnab knows",
            Self::Phrase => "A standard text",
            Self::Product => "The product, if sipnab knows it",
            Self::Host => "The port",
            Self::CallId => "The `@`",
            Self::Branch => "`z9hG4bK`",
            Self::SessionId => "A nil UUID",
        }
    }
}

impl HeaderRule {
    /// What stays of the header, as the documentation says it.
    fn stays(self) -> String {
        match self {
            Self::Remove => "None: sipnab removes the header".to_owned(),
            Self::One(keep) => keep.stays().to_owned(),
            Self::List(keep, []) => keep.stays().to_owned(),
            Self::List(keep, params) => {
                format!("{}; parameters: {}", keep.stays(), names(params))
            }
            Self::Params(params) => format!("Parameters: {}", names(params)),
            Self::Addresses(_) => {
                "The form of each address, the port and the parameters sipnab knows".to_owned()
            }
            Self::Via => format!(
                "The protocol and the port; parameters: {}",
                names(VIA_PARAMS)
            ),
            Self::ChargingVector => {
                "The parameters sipnab knows, `void` and the hop numbers".into()
            }
            Self::CSeq => {
                "Numbers up to six digits, the steps of longer ones, and a method sipnab knows"
                    .to_owned()
            }
            Self::Warning => "The code, the port and a standard text".to_owned(),
            Self::RetryAfter => "The seconds and `duration`".to_owned(),
            Self::Date => "The date".to_owned(),
        }
    }
}

/// The names of `params` for the documentation.
fn names(params: Params) -> String {
    params
        .iter()
        .map(|(name, _)| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The Markdown table of the known headers that `docs/vcon.md` carries: the
/// headers with one rule share a row, in the order of their first name.
#[must_use]
pub fn header_table() -> String {
    let mut rows: Vec<(String, Vec<&str>)> = Vec::new();
    for (name, rule) in HEADERS {
        let stays = rule.stays();
        match rows.iter_mut().find(|(s, _)| *s == stays) {
            Some((_, headers)) => headers.push(name),
            None => rows.push((stays, vec![name])),
        }
    }
    let mut out = String::from("| What stays | Headers |\n|---|---|\n");
    for (stays, headers) in rows {
        let list: Vec<String> = headers.iter().map(|h| format!("`{h}`")).collect();
        out.push_str(&format!("| {stays} | {} |\n", list.join(", ")));
    }
    out.push_str(&format!(
        "| Which lines are equal, under the name `{UNKNOWN_HEADER}` | Every other header |\n"
    ));
    out
}

/// The names of the known headers, for a test that has to reach every one.
#[must_use]
pub fn header_names() -> Vec<&'static str> {
    HEADERS.iter().map(|(name, _)| *name).collect()
}
