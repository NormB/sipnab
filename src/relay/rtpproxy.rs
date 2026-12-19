// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The rtpproxy control protocol, which is text and not bencode.
//!
//! # Where these facts come from
//!
//! Every rule here traces to `sippy/rtpproxy` at `master`, read on 2026-09-10
//! and recorded in the RP1 backlog entry rather than recalled. That entry is
//! explicit that the protocol must not be taken from memory, including its
//! author's, so this decodes what was read and refuses the rest:
//!
//! * command letters from `src/rtpp_command_parse.c`, case-insensitive
//! * `U`/`L` as the media-creating pair, from `handle_command` in
//!   `src/rtpp_command.c`, which inverts `find_stream` for every op but
//!   `UPDATE`
//! * `R`/`C` creating RECORDING streams
//! * the cookie as datagram-only, gated on `umode != 0` with the comment
//!   *"Stream communication mode doesn't use cookie"*
//! * reply grammar from `src/rtpp_command_reply.c`
//! * argument bounds: `UPDATE` 5..8, `LOOKUP` 5..6, `DELETE` 3..4
//!
//! # A recording stream is not a leg
//!
//! `R` and `C` create streams, and attributing one as an ordinary participant
//! invents somebody the call never had. [`Stream`] keeps the two apart at the
//! type level rather than in a caller's memory, which is the same reason the
//! NG decoder carries `MediaCreating`.
//!
//! # What this deliberately does not decode
//!
//! Command modifiers. rtpproxy attaches them to the verb letter and the entry
//! recorded no grammar for them, so they are preserved verbatim and left
//! uninterpreted. Guessing would be inventing protocol.
//!
//! # The operator names the socket
//!
//! rtpproxy's default control socket is a UNIX socket, which a passive capture
//! cannot see at all. A UDP socket is opt-in (`-s udp:ADDR[:PORT]`), and one
//! given without a port listens on 22222 (`rtpproxy.8`; `CPORT` in
//! `src/rtpp_defines.h`, sippy/rtpproxy 630f75e). So this serves deployments
//! that configured a UDP control socket, and the operator names its address
//! and port. Nothing here assumes 22222: a datagram believed at a guessed
//! socket names a call, and anything that can send to that port could send it.

/// What a command creates, when it creates anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// A media stream between the call's own participants.
    Ordinary,
    /// A recording or forking stream. Never an ordinary leg: attributing one
    /// as a participant invents somebody the call never had.
    Recording,
}

/// A reply, in the three shapes `src/rtpp_command_reply.c` writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `E<decimal>` — codes are in `src/rtpp_command_ecodes.h`.
    Error(u32),
    /// A bare integer, which `V` and the stats commands return.
    Number(i64),
    /// The `<port> <address>` pair `U` and `L` return.
    Media {
        /// Port the relay allocated.
        port: u16,
        /// Address it allocated the port on, as written.
        address: String,
    },
    /// Free text, which `I` and the stats commands return over several lines.
    ///
    /// Kept verbatim and unparsed. Those lines are a human-readable report
    /// whose shape is not a wire contract, and inventing a schema for them
    /// would assert a grammar the relay never offered.
    Text(String),
}

/// One decoded control datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtpproxyControl {
    /// A command from the signaling element to the relay.
    Command {
        /// Leading cookie, which pairs this with its reply.
        cookie: String,
        /// The verb, normalized to upper case.
        verb: char,
        /// Anything attached to the verb letter, preserved and uninterpreted.
        modifiers: String,
        /// Arguments after the verb, in wire order.
        args: Vec<String>,
    },
    /// A reply from the relay.
    Reply {
        /// The cookie echoed back, which is how a duplicate is visible.
        cookie: String,
        /// What it said.
        reply: Reply,
    },
}

/// Longest token this will read, in bytes.
///
/// A text protocol's denial-of-service shape is an unbounded token — a cookie
/// with no end, a line with no terminator — which a length-prefixed binary
/// protocol cannot have. rtpproxy's own buffers are far smaller than this; the
/// bound exists so a sniffed datagram cannot make the decoder allocate.
const MAX_TOKEN: usize = 512;

/// Longest datagram this will look at.
const MAX_DATAGRAM: usize = 8192;

/// What `verb` creates, or `None` when it creates nothing.
///
/// `U` may create the session and `L` looks one up; both yield ordinary media.
/// `R` and `C` create RECORDING streams, which is the distinction the whole
/// attribution path rests on.
#[must_use]
pub fn creates(verb: char) -> Option<Stream> {
    match verb.to_ascii_uppercase() {
        'U' | 'L' => Some(Stream::Ordinary),
        'R' | 'C' => Some(Stream::Recording),
        _ => None,
    }
}

/// What one command letter permits, read from `rtpp_command_parse.c`.
///
/// `(min_argc, max_argc, modifiers allowed)`, counted as rtpproxy counts: the
/// verb token plus its arguments. Every field is the value in that file's arm
/// for the letter, not a default invented here -- the first version of this
/// function carried real bounds for three commands and `(1, 20)` for the other
/// ten, which is how a five-line `I` REPLY decoded as a confident `S` command
/// with fourteen arguments.
///
/// `RTPP_QUERY_NSTATS` and the `get_stats` count are runtime values in
/// rtpproxy, so `Q` and `G` take the parser's own ceiling here. Both are
/// bounded, which is the property that matters; neither is `usize::MAX`.
fn command_rules(verb: char, modifiers: &str) -> Option<(usize, usize, bool)> {
    // `VF` is its own command, not `V` carrying a modifier. rtpproxy's parser
    // consumes the `F` and then sets `has_cmods = 0` for what remains, so the
    // feature query takes exactly two arguments and bare `V` takes one. A
    // table that treated `V` as modifier-free for both refused `VF 20040107`
    // outright -- which a real relay answers -- and that is how this was found.
    if verb == 'V' {
        return Some(match modifiers {
            m if m.eq_ignore_ascii_case("F") => (2, 2, true),
            "" => (1, 1, false),
            _ => return None,
        });
    }
    Some(match verb {
        'U' => (5, 8, true),
        'L' => (5, 6, true),
        'D' => (3, 4, true),
        'P' => (5, 6, true),
        'R' => (3, 4, true),
        'C' => (4, 5, true),
        // Stop-play takes NO modifiers, which is the rule that refuses
        // `Sessions` -- the first word of the `I` reply -- on its face.
        'S' => (3, 4, false),
        'N' => (3, 4, true),
        'I' => (1, 1, true),
        'Q' => (3, RTPC_MAX_ARGC, true),
        'X' => (1, 1, false),
        'G' => (1, RTPC_MAX_ARGC, true),
        _ => return None,
    })
}

/// Ceiling for the two commands whose real maximum is a runtime value.
///
/// `Q` is `4 + RTPP_QUERY_NSTATS` and `G` is the statistic count plus one, both
/// resolved inside rtpproxy. A fixed bound here is the honest approximation:
/// it is generous enough not to refuse real traffic and finite, which is the
/// property a sniffed datagram must not be able to defeat.
const RTPC_MAX_ARGC: usize = 64;

/// Decode one control datagram, given which way it was going.
///
/// `to_relay` is the caller's statement of direction, not a guess made here.
/// Content cannot separate the two grammars: an `I` reply begins
/// `<cookie> sessions created: ...` and `sessions` starts with the stop-play
/// letter, so parsing it as a command yields a confident wrong answer. A
/// passive observer knows the direction from the destination port, which is
/// why the seam passes one.
#[must_use]
pub fn decode(payload: &[u8], to_relay: bool) -> Option<RtpproxyControl> {
    if to_relay {
        decode_command(payload)
    } else {
        decode_reply(payload)
    }
}

/// Decode a datagram heading TO the relay, which is a command.
#[must_use]
pub fn decode_command(payload: &[u8]) -> Option<RtpproxyControl> {
    if payload.is_empty() || payload.len() > MAX_DATAGRAM {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    // A command is ONE line. The protocol is line-oriented, and treating `\n`
    // as ordinary whitespace is what let a five-line reply flatten into a
    // single command carrying its later lines as arguments. Checked before
    // anything is parsed, because it is decidable from the bytes alone.
    if text.trim_end_matches(['\r', '\n']).contains(['\n', '\r']) {
        return None;
    }
    let mut tokens = text.split_ascii_whitespace();
    let cookie = tokens.next()?;
    if cookie.len() > MAX_TOKEN {
        return None;
    }
    let second = tokens.next()?;
    if second.len() > MAX_TOKEN {
        return None;
    }

    // The verb is the first character; anything after it on that token is a
    // modifier this does not interpret.
    let verb = second.chars().next()?.to_ascii_uppercase();
    let modifiers = second[verb.len_utf8()..].to_string();
    // An oversized argument refuses the whole command, checked before the
    // token is copied: ending the list there instead would leave a shorter
    // list that can still fit the verb's bounds, a command never sent.
    let mut args: Vec<String> = Vec::new();
    for token in tokens {
        if token.len() > MAX_TOKEN {
            return None;
        }
        args.push(token.to_string());
    }

    // Counted as rtpproxy counts: the verb token plus its arguments.
    let (low, high, modifiers_allowed) = command_rules(verb, &modifiers)?;
    if !modifiers_allowed && !modifiers.is_empty() {
        return None;
    }
    let argc = 1 + args.len();
    if argc < low || argc > high {
        return None;
    }

    Some(RtpproxyControl::Command {
        cookie: cookie.to_string(),
        verb,
        modifiers,
        args,
    })
}

/// Decode a datagram heading FROM the relay, which is a reply.
///
/// Three shapes from `src/rtpp_command_reply.c` plus the free text `I` and the
/// stats commands return. The cookie comes first in every one, which is what
/// pairs a reply with its command and what makes a retransmission visible.
#[must_use]
pub fn decode_reply(payload: &[u8]) -> Option<RtpproxyControl> {
    if payload.is_empty() || payload.len() > MAX_DATAGRAM {
        return None;
    }
    let text = std::str::from_utf8(payload).ok()?;
    let (cookie, rest) = text.split_once(char::is_whitespace)?;
    if cookie.is_empty() || cookie.len() > MAX_TOKEN {
        return None;
    }
    let rest = rest.trim_end_matches(['\r', '\n']);
    if rest.is_empty() {
        return None;
    }

    let reply = if let Some(code) = rest.strip_prefix(['E', 'e'])
        && !code.is_empty()
        && code.bytes().all(|b| b.is_ascii_digit())
    {
        Reply::Error(code.parse().ok()?)
    } else {
        let mut fields = rest.split_ascii_whitespace();
        let first = fields.next()?;
        let second = fields.next();
        match (first.bytes().all(|b| b.is_ascii_digit()), second) {
            // `<port> <address>`, and nothing after it.
            (true, Some(address)) if fields.next().is_none() && address.len() <= MAX_TOKEN => {
                Reply::Media {
                    port: first.parse().ok()?,
                    address: address.to_string(),
                }
            }
            (true, None) => Reply::Number(first.parse().ok()?),
            // Anything else is the free-text report. Kept whole rather than
            // parsed: its lines are a human-readable shape nobody promised as
            // a wire contract, and inventing a schema for them would assert a
            // grammar the relay never offered.
            _ => Reply::Text(rest.to_string()),
        }
    };

    Some(RtpproxyControl::Reply {
        cookie: cookie.to_string(),
        reply,
    })
}

/// The rtpproxy control decoder, behind the relay seam.
///
/// Holds the control port because the operator chose it. rtpproxy's default
/// control socket is a UNIX socket, which a passive capture cannot see at all;
/// a UDP one is opt-in, on 22222 when no port is given. An operator names the
/// port or there is nothing to decode, and assuming 22222 would make every
/// datagram on that port a candidate control message.
#[derive(Debug, Clone, Copy)]
pub struct RtpproxyDecoder {
    /// The UDP port the relay's control socket listens on.
    control_port: u16,
}

impl RtpproxyDecoder {
    /// A decoder for a relay whose control socket the operator has named.
    #[must_use]
    pub fn on_port(control_port: u16) -> Self {
        Self { control_port }
    }
}

impl super::ControlDecoder for RtpproxyDecoder {
    /// Decode a sniffed datagram, using its destination to know which way it
    /// went.
    ///
    /// This is why the seam passes a port. Commands and replies share a cookie
    /// and cannot be told apart by content alone in every case -- a real `I`
    /// reply parses as a plausible command until the line, modifier and
    /// argument-count rules refuse it, and relying on those alone would leave
    /// the next reply shape to find the same hole again.
    fn decode(&self, payload: &[u8], dst_port: u16) -> Option<super::DecodedControl> {
        let to_relay = dst_port == self.control_port;
        let decoded = decode(payload, to_relay)?;

        let (command, call_id, correlation_id) = match &decoded {
            RtpproxyControl::Command {
                cookie, verb, args, ..
            } => {
                if creates(*verb) == Some(Stream::Ordinary) {
                    super::note_media_creating_command();
                }
                // `has_call_id` is 0 for `V`, `I`, `X` and `G`; for the rest
                // the call-id is the first argument. Reading one out of a
                // command that carries none would name a call from whatever
                // happened to sit in that position.
                let call_id = match verb {
                    'V' | 'I' | 'X' | 'G' => None,
                    _ => args.first().cloned(),
                };
                (Some(verb.to_string()), call_id, Some(cookie.clone()))
            }
            RtpproxyControl::Reply { cookie, .. } => (None, None, Some(cookie.clone())),
        };

        Some(super::DecodedControl {
            // A sniffed UDP datagram is authenticated by nothing. rtpproxy's
            // text protocol carries no credential of any kind, so there is no
            // stronger claim available to make.
            delivery: super::ControlDelivery::BareDatagram,
            message: super::ControlMessage {
                command,
                call_id,
                // rtpproxy's text protocol carries no SDP. Unlike rtpengine's
                // ng, the signaling element parses and rewrites SDP itself and
                // tells the relay only addresses and ports, so `None` here is
                // a property of the protocol rather than a gap in this
                // decoder.
                sdp_bytes: None,
            },
            correlation_id,
            // A bare datagram is not believed on any port, so the question
            // does not apply -- which is not the same as answering `false`.
            on_believed_mirror_port: None,
        })
    }
}

/// What a reply MEANS, once paired with the command it answers.
///
/// The number alone says nothing. rtpproxy answers a delete with `0` for
/// success, a feature query with `0` for absent, and a delete-all with `0` for
/// success again -- three readings of one byte, observed from a real relay in
/// a single session. A decoder handing back `Number(0)` leaves a reader to
/// remember which question was asked, which is the kind of interpretation that
/// gets done wrong once and then trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Meaning {
    /// The command did what it asked.
    Succeeded,
    /// The command failed, with the relay's own code.
    Failed(u32),
    /// The relay allocated media for this call.
    Allocated {
        /// Port it opened.
        port: u16,
        /// Address it opened the port on.
        address: String,
    },
    /// The queried feature is present.
    FeaturePresent,
    /// The queried feature is absent. NOT a failure: the relay answered.
    FeatureAbsent,
    /// The control protocol version the relay speaks.
    ProtocolVersion(i64),
    /// A number this reply's command gives no reading for.
    ///
    /// Reported rather than guessed. A verb whose numeric answer has no
    /// documented meaning gets the number back unchanged, which is honest
    /// about the limit instead of inventing a schema.
    Uninterpreted(i64),
    /// Free text the relay returned, kept whole.
    Report(String),
}

/// Read a reply in the light of the command it answers.
///
/// `None` when the two do not pair. The cookie is the only thing joining them,
/// and interpreting a reply against a command it did not answer produces a
/// confident statement about the wrong call -- worse than declining, because
/// it resolves.
#[must_use]
pub fn interpret(command: &RtpproxyControl, reply: &RtpproxyControl) -> Option<Meaning> {
    let (
        RtpproxyControl::Command {
            cookie,
            verb,
            modifiers,
            ..
        },
        RtpproxyControl::Reply {
            cookie: echoed,
            reply,
        },
    ) = (command, reply)
    else {
        return None;
    };
    if cookie != echoed {
        return None;
    }

    Some(match reply {
        Reply::Error(code) => Meaning::Failed(*code),
        Reply::Media { port, address } => Meaning::Allocated {
            port: *port,
            address: address.clone(),
        },
        Reply::Text(body) => Meaning::Report(body.clone()),
        Reply::Number(n) => match verb {
            // `VF` is a yes/no about one feature. `V` alone is the version, and
            // the two are told apart by the modifier rather than by the number,
            // because both answer with a bare integer.
            'V' if modifiers.eq_ignore_ascii_case("F") => {
                if *n == 0 {
                    Meaning::FeatureAbsent
                } else {
                    Meaning::FeaturePresent
                }
            }
            'V' => Meaning::ProtocolVersion(*n),
            // Teardown answers zero for success. A non-zero number here is not
            // a documented shape, so it is handed back rather than read as a
            // failure the relay did not report.
            'D' | 'X' if *n == 0 => Meaning::Succeeded,
            _ => Meaning::Uninterpreted(*n),
        },
    })
}

use super::reconcile::RelayLink;

/// Pairs rtpproxy's commands with their replies (RP-WIRE).
///
/// What sipnab needs is split across two datagrams: the command names the call
/// and the reply names the port the relay opened, and only the cookie joins
/// them. So a command that can open the call's media waits here until its
/// reply arrives, and the pair comes out as the same [`RelayLink`] a relay's
/// startup snapshot produces, so both reach the stream store one way.
///
/// Only `U` and `L` wait. `R` and `C` open recording streams, which are never
/// the call's own media, and every other command opens nothing, so their
/// replies have nothing to pair with and pass through.
///
/// Bounded. A relay that never answers, or a capture that saw one direction
/// only, would otherwise grow this without limit; past `capacity` the oldest
/// waiting command is dropped, and its reply later names nothing.
#[derive(Debug)]
pub struct Pairing {
    /// Most unanswered commands held at once.
    capacity: usize,
    /// cookie -> (sequence it was stored under, the call it names).
    waiting: std::collections::HashMap<String, (u64, String)>,
    /// Arrival order, for eviction. Entries whose sequence no longer matches
    /// `waiting` were answered or replaced and are skipped.
    order: std::collections::VecDeque<(u64, String)>,
    /// Sequence the next stored command gets.
    next: u64,
}

impl Pairing {
    /// An empty table holding at most `capacity` unanswered commands.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            waiting: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            next: 0,
        }
    }

    /// Unanswered commands held.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.waiting.len()
    }

    /// Take one decoded datagram, and return the media it names once a reply
    /// completes a command.
    ///
    /// A retransmitted command (rtpproxy retries reuse the cookie) replaces
    /// the waiting one rather than adding a second, and a retransmitted reply
    /// after its pair names nothing, so a retry never multiplies what is named.
    pub fn observe(&mut self, control: RtpproxyControl) -> Option<RelayLink> {
        match control {
            RtpproxyControl::Command {
                cookie, verb, args, ..
            } => {
                if creates(verb) == Some(Stream::Ordinary)
                    && let Some(call_id) = args.into_iter().next()
                {
                    self.wait(cookie, call_id);
                }
                None
            }
            RtpproxyControl::Reply { cookie, reply } => {
                let (_, call_id) = self.waiting.remove(&cookie)?;
                let Reply::Media { port, address } = reply else {
                    return None;
                };
                // Matched against packets, which carry addresses. A name would
                // need resolving, and resolving what a sniffed datagram says is
                // a lookup made on its sender's behalf.
                let address = address.parse().ok()?;
                Some(RelayLink {
                    address,
                    port,
                    call_id,
                })
            }
        }
    }

    /// Hold a command that can open the call's media until its reply comes,
    /// dropping the oldest held command past `capacity`.
    fn wait(&mut self, cookie: String, call_id: String) {
        let seq = self.next;
        self.next += 1;
        self.waiting.insert(cookie.clone(), (seq, call_id));
        self.order.push_back((seq, cookie));
        while self.waiting.len() > self.capacity {
            let Some((seq, cookie)) = self.order.pop_front() else {
                break;
            };
            if self.waiting.get(&cookie).is_some_and(|(s, _)| *s == seq) {
                self.waiting.remove(&cookie);
            }
        }
        // Answered and replaced entries leave stale order entries behind;
        // drop them before they outnumber the live ones.
        if self.order.len() > self.capacity.saturating_mul(2) {
            let waiting = &self.waiting;
            self.order
                .retain(|(seq, cookie)| waiting.get(cookie).is_some_and(|(s, _)| s == seq));
        }
    }
}

/// Unanswered commands held per relay before the oldest is dropped.
///
/// Far above what a healthy relay leaves waiting: rtpproxy answers within a
/// round trip, so this fills only when replies are not being captured at all.
const PAIRING_CAPACITY: usize = 4096;

/// One pairing table per relay control socket the operator named.
static PAIRINGS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::net::SocketAddr, Pairing>>,
> = std::sync::LazyLock::new(Default::default);

thread_local! {
    /// This thread's own pairing tables, while [`with_worker_pairings`] runs.
    static WORKER_PAIRINGS: std::cell::RefCell<
        Option<std::collections::HashMap<std::net::SocketAddr, Pairing>>,
    > = const { std::cell::RefCell::new(None) };
}

/// Run `f` with pairing tables of this thread's own in place of the
/// process-wide ones, empty at the start and dropped at the end.
///
/// For a `--cores` worker. Each worker reads every rtpproxy control datagram,
/// the ones it owns and copies of the rest (see `crate::parallel`), so that
/// the media a reply names reaches every worker at the same place in the
/// capture. Pairing the copies against the process-wide table would pair
/// each datagram once per worker, in whatever order the threads ran. With a
/// table each, every worker pairs every datagram once, in read order, and
/// names what `--cores 1` names from its one table.
///
/// Nested calls keep the outer tables.
pub fn with_worker_pairings<R>(f: impl FnOnce() -> R) -> R {
    /// Restores what the scope found, on every path out.
    struct Restore(Option<Option<std::collections::HashMap<std::net::SocketAddr, Pairing>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(outer) = self.0.take() {
                WORKER_PAIRINGS.with(|w| *w.borrow_mut() = outer);
            }
        }
    }
    let outer = WORKER_PAIRINGS.with(|w| {
        let mut w = w.borrow_mut();
        if w.is_some() {
            None
        } else {
            Some(w.replace(std::collections::HashMap::new()))
        }
    });
    let _restore = Restore(outer);
    f()
}

/// Pair `decoded` against `control`'s table: this thread's own inside
/// [`with_worker_pairings`], the process-wide one otherwise.
fn pair_on(control: std::net::SocketAddr, decoded: RtpproxyControl) -> Option<RelayLink> {
    let local = WORKER_PAIRINGS.with(|w| {
        w.borrow_mut().as_mut().map(|tables| {
            tables
                .entry(control)
                .or_insert_with(|| Pairing::new(PAIRING_CAPACITY))
                .observe(decoded.clone())
        })
    });
    if let Some(link) = local {
        return link;
    }
    PAIRINGS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(control)
        .or_insert_with(|| Pairing::new(PAIRING_CAPACITY))
        .observe(decoded)
}

/// Decode a datagram to or from the relay control socket `control`, and pair
/// it with what that socket has seen.
///
/// `None` when the datagram neither goes to nor comes from `control`, or is
/// not rtpproxy control at all. `Some` with no link when it is control that
/// names nothing yet. The table is process-wide, except inside a `--cores`
/// worker, which pairs every control datagram against a table of its own
/// ([`with_worker_pairings`]).
///
/// The cookie travels with the answer whether or not it names anything, so a
/// retried command is countable even when it opens no media (RP4).
#[must_use]
pub fn observe_on(
    control: std::net::SocketAddr,
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    payload: &[u8],
) -> Option<(Option<RelayLink>, crate::relay_vocab::ControlCookie)> {
    let to_relay = if dst == control {
        true
    } else if src == control {
        false
    } else {
        return None;
    };
    let decoded = decode(payload, to_relay)?;
    let cookie = match &decoded {
        RtpproxyControl::Command { cookie, .. } | RtpproxyControl::Reply { cookie, .. } => {
            cookie.clone()
        }
    };
    let link = pair_on(control, decoded);
    Some((
        link,
        crate::relay_vocab::ControlCookie {
            relay: control,
            peer: if to_relay { src } else { dst },
            implementation: crate::relay_vocab::RelayImplementation::Rtpproxy,
            cookie,
            command: to_relay,
        },
    ))
}

/// Statistics from an `I` (info) reply's free text (ST3).
///
/// rtpproxy's `I` answers five `label: value` lines -- `sessions created: 0`,
/// `active sessions`, `active streams`, `packets received`, `packets
/// transmitted`. `decode_reply` keeps the whole body as `Reply::Text` because
/// its lines are not a promised wire grammar; ST-S2 recorded them as the
/// documented shape, so THIS is where that documented shape is read, and
/// nowhere in the decoder that must stay grammar-agnostic.
///
/// The label is kept exactly as the relay wrote it, spaces and all: it is the
/// relay's own name, and `active sessions` has no `G` identifier at all, so
/// there is nothing to normalize it to. A line without a `: ` is skipped
/// rather than guessed at.
#[must_use]
pub fn info_statistics(reply_text: &str) -> Vec<(String, String)> {
    reply_text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(label, value)| (label.trim().to_string(), value.trim().to_string()))
        .filter(|(label, value)| !label.is_empty() && !value.is_empty())
        .collect()
}

/// The five positional per-session counters of a `Q` reply (ST3).
///
/// `Q` answers `ttl npkts_ina npkts_ino nrelayed ndropped` as five
/// space-separated integers -- the order is the binary's own format string,
/// recorded in ST-S2 and corroborated by `nrelayed == npkts_ina + npkts_ino`
/// on a live call. A reply that is not exactly five integer fields is REFUSED
/// (`None`): labeling fewer or more by these names would name a counter from
/// whatever sat in the position, the mistake the decoder already refuses
/// elsewhere.
#[must_use]
pub fn query_statistics(reply_text: &str) -> Option<Vec<(String, String)>> {
    const FIELDS: [&str; 5] = ["ttl", "npkts_ina", "npkts_ino", "nrelayed", "ndropped"];
    let values: Vec<&str> = reply_text.split_whitespace().collect();
    // Exactly five, every one an integer, or nothing. Fewer or more, or a
    // non-numeric field, means this is not the positional Q reply and naming
    // the fields would invent a schema.
    if values.len() != FIELDS.len()
        || !values
            .iter()
            .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(
        FIELDS
            .iter()
            .zip(values.iter())
            .map(|(name, v)| ((*name).to_string(), (*v).to_string()))
            .collect(),
    )
}
