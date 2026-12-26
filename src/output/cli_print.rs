// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Colored terminal output for SIP messages.
//!
//! Formats SIP messages with ANSI color codes for method-based highlighting,
//! timestamp display, and optional payload truncation. Designed for live
//! conventional terminal capture output.

use std::fmt::Write as _;
use std::io::Write;

use chrono::{DateTime, Utc};

use crate::sip::SipMessage;

// ── ANSI escape codes ───────────────────────────────────────────────

/// ANSI reset — ends any active color span.
const RESET: &str = "\x1b[0m";
/// ANSI green — INVITE requests and 2xx responses.
const GREEN: &str = "\x1b[32m";
/// ANSI red — BYE and CANCEL requests.
const RED: &str = "\x1b[31m";
/// ANSI bold red — error responses (4xx-6xx).
const BOLD_RED: &str = "\x1b[1;31m";
/// ANSI cyan — provisional responses (1xx).
const CYAN: &str = "\x1b[36m";
/// ANSI yellow — other methods and 3xx responses.
const YELLOW: &str = "\x1b[33m";

/// Controls whether ANSI color codes are emitted in output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    /// Emit colors only when stdout is a TTY.
    Auto,
    /// Always emit ANSI color codes.
    Always,
    /// Never emit ANSI color codes.
    Never,
}

/// Options controlling SIP message display formatting.
#[derive(Debug, Clone)]
pub struct OutputOptions {
    /// When to emit ANSI color codes.
    pub color: ColorMode,
    /// If `true`, show time since previous message instead of absolute timestamp.
    pub delta_time: bool,
    /// If `Some(n)`, truncate the displayed payload at `n` bytes.
    pub payload_limit: Option<usize>,
    /// If `true`, show messages even when the body is empty.
    pub show_empty: bool,
    /// If `true`, annotate the transport tag with the IANA IP protocol number
    ///, e.g. `UDP(17)`.
    pub show_proto_number: bool,
}

impl Default for OutputOptions {
    /// Defaults: auto color, absolute timestamps, no payload limit, show
    /// empty-bodied messages, no proto-number annotation.
    fn default() -> Self {
        Self {
            color: ColorMode::Auto,
            delta_time: false,
            payload_limit: None,
            show_empty: true,
            show_proto_number: false,
        }
    }
}

/// Print a SIP message in colored format to stdout.
///
/// Format: `timestamp src:port -> dst:port method/status_code`
///
/// Color scheme:
/// - INVITE = green
/// - BYE = red
/// - Error responses (4xx-6xx) = bold red
/// - Provisional responses (1xx) = cyan
/// - Other responses = yellow
///
/// The `prev_timestamp` is used when `opts.delta_time` is `true` to compute
/// the time delta from the previous message.
///
/// # Side effects
///
/// Locks stdout, writes the formatted message, and flushes. Writes are
/// best-effort: errors (e.g. broken pipe from `| head`) are swallowed
/// rather than panicking the capture process.
pub fn print_sip_message(
    msg: &SipMessage,
    opts: &OutputOptions,
    prev_timestamp: Option<DateTime<Utc>>,
) {
    let output = format_sip_message(msg, opts, prev_timestamp);
    let mut handle = crate::output::stdout::lock();
    // Best-effort write; don't panic on broken pipe
    let _ = handle.write_all(output.as_bytes());
    let _ = handle.flush();
}

/// Format a SIP message into a display string (testable without stdout).
///
/// # Arguments
///
/// * `msg` — The parsed SIP message to render.
/// * `opts` — Color mode, delta-time, payload truncation, empty-body, and
///   proto-number options.
/// * `prev_timestamp` — Previous message's timestamp for delta-time mode
///   (`None` renders `+0.000s`).
///
/// # Returns
///
/// The newline-terminated header line, followed by the raw message text
/// when the body is non-empty or `show_empty` is set (truncated with a
/// `[truncated]` marker under `payload_limit`). The sender's text is given as
/// a terminal may show it ([`crate::text::terminal_block`]). Pure — nothing
/// printed.
pub fn format_sip_message(
    msg: &SipMessage,
    opts: &OutputOptions,
    prev_timestamp: Option<DateTime<Utc>>,
) -> String {
    let use_color = should_use_color(opts.color);
    // The summary line, then the whole message when it is shown: sized once
    // for both, so appending the message does not grow the buffer again.
    let mut out = String::with_capacity(160 + msg.raw.len());

    // Timestamp, written straight into the line.
    if opts.delta_time {
        if let Some(prev) = prev_timestamp {
            let delta = msg.timestamp.signed_duration_since(prev);
            let ms = delta.num_milliseconds();
            // Derive the sign from the whole delta so sub-second negatives
            // (where `ms / 1000` truncates to 0 and loses the sign) still
            // render as e.g. `-0.500s`.
            let sign = if ms < 0 { "-" } else { "+" };
            let abs_ms = ms.unsigned_abs();
            let _ = write!(out, "{sign}{}.{:03}s", abs_ms / 1000, abs_ms % 1000);
        } else {
            out.push_str("+0.000s");
        }
    } else {
        write_clock(&mut out, &msg.timestamp);
    }

    // Method or status descriptor, in the sender's words.
    let label = msg.label();
    let label = crate::text::terminal_line(&label);
    let (descriptor, color_code) = if msg.is_request {
        let method = msg.method.as_ref().map(|m| m.as_str()).unwrap_or("???");
        let color = match method {
            "INVITE" => GREEN,
            "BYE" => RED,
            "CANCEL" => RED,
            _ => YELLOW,
        };
        (label, color)
    } else {
        let code = msg.status_code.unwrap_or(0);
        let color = match code {
            100..=199 => CYAN,
            200..=299 => GREEN,
            300..=399 => YELLOW,
            400..=699 => BOLD_RED,
            _ => RESET,
        };
        (label, color)
    };

    // Build the header line
    if use_color {
        let _ = write!(
            out,
            " {src}:{sp} -> {dst}:{dp} {color}{desc}{reset}",
            src = msg.src_addr,
            sp = msg.src_port,
            dst = msg.dst_addr,
            dp = msg.dst_port,
            color = color_code,
            desc = descriptor,
            reset = RESET,
        );
    } else {
        let _ = write!(
            out,
            " {src}:{sp} -> {dst}:{dp} {desc}",
            src = msg.src_addr,
            sp = msg.src_port,
            dst = msg.dst_addr,
            dp = msg.dst_port,
            desc = descriptor,
        );
    }

    // Transport tag (optionally annotated with the IP proto number)
    out.push(' ');
    out.push_str(msg.transport.as_str());
    if opts.show_proto_number {
        let _ = write!(out, "({})", msg.transport.ip_proto_number());
    }

    // Where the bytes came from, when it is not the wire. The addresses above
    // are rendered from whatever the message carries, and for a uprobe read
    // that is `0.0.0.0:0 -> 0.0.0.0:0` — which is exactly what a capture with
    // unparsed addressing looks like. `InputOrigin::line_note` owns both the
    // decision and the spelling, so this line and the TUI's raw viewer cannot
    // drift apart.
    if let Some(note) = msg
        .input_origin
        .and_then(crate::capture::parse::InputOrigin::line_note)
    {
        out.push_str(note);
    }
    out.push('\n');

    // Payload (optional, with truncation)
    if !msg.body.is_empty() || opts.show_empty {
        // The checked conversion first: it gives the same text when the
        // message is UTF-8, as nearly every SIP message is, without the lossy
        // decoder's chunk walk, which was 1.8% of a `-N` run over a SIP-only
        // capture.
        let raw_str = match std::str::from_utf8(&msg.raw) {
            Ok(text) => std::borrow::Cow::Borrowed(text),
            Err(_) => String::from_utf8_lossy(&msg.raw),
        };
        // Before the cut below, which could part a CR from its LF.
        let raw_str = crate::text::terminal_block(&raw_str);
        match opts.payload_limit {
            Some(limit) if raw_str.len() > limit => {
                // Back the cut up to a char boundary — the limit is a byte
                // count and may land inside a multibyte UTF-8 sequence.
                let cut = crate::text::floor_char_boundary(&raw_str, limit);
                out.push_str(&raw_str[..cut]);
                out.push_str("\n[truncated]\n");
            }
            _ => {
                // We only reach here when the message has a body OR show_empty
                // is set (the outer guard). Either way, print the full raw so
                // bodyless messages reveal their header block instead of being
                // stuck at the one-line summary.
                out.push_str(&raw_str);
                if !raw_str.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
    }

    out
}

/// Whether the message lines on stdout get color under `mode`.
///
/// # Side effects
///
/// Reads `isatty(STDOUT_FILENO)` and the `NO_COLOR` environment variable.
fn should_use_color(mode: ColorMode) -> bool {
    use_color(mode, stdout_color_probe)
}

/// Whether stdout is a terminal, and whether `NO_COLOR` asks for no color.
///
/// # Side effects
///
/// Reads `isatty(STDOUT_FILENO)` and the `NO_COLOR` environment variable.
fn stdout_color_probe() -> (bool, bool) {
    use rustix::stdio::stdout;
    (
        rustix::termios::isatty(stdout()),
        no_color_requested(std::env::var_os("NO_COLOR").as_deref()),
    )
}

/// Append `ts` as `HH:MM:SS.mmm`, the text chrono's `%H:%M:%S%.3f` writes.
///
/// Written digit by digit because it runs once per printed message: chrono
/// parses the format string and builds a temporary `String` each time, which
/// was about 3% of a `-N` run over a SIP-only capture. The rules are
/// chrono 0.4's: a leap second (nanoseconds past 1,000,000,000) prints as
/// second 60, and milliseconds are truncated, never rounded.
fn write_clock(out: &mut String, ts: &DateTime<Utc>) {
    use chrono::Timelike as _;
    let nanos = ts.nanosecond();
    let second = ts.second() + nanos / 1_000_000_000;
    let millis = nanos / 1_000_000 % 1000;
    push_two_digits(out, ts.hour());
    out.push(':');
    push_two_digits(out, ts.minute());
    out.push(':');
    push_two_digits(out, second);
    out.push('.');
    push_digit(out, millis / 100);
    push_digit(out, millis / 10 % 10);
    push_digit(out, millis % 10);
}

/// Append `n` (below 100) as two decimal digits.
fn push_two_digits(out: &mut String, n: u32) {
    push_digit(out, n / 10 % 10);
    push_digit(out, n % 10);
}

/// Append the decimal digit `d` (below 10).
fn push_digit(out: &mut String, d: u32) {
    out.push(char::from_digit(d, 10).unwrap_or('0'));
}

/// Whether `mode` colors the message lines, asking `probe` (is the stream a
/// terminal, is `NO_COLOR` set) only for [`ColorMode::Auto`].
///
/// An explicit mode needs no probe, and the probe is a system call: asking
/// it for every printed message cost an `isatty` per SIP message.
fn use_color(mode: ColorMode, probe: impl FnOnce() -> (bool, bool)) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            let (is_terminal, no_color) = probe();
            color_enabled(mode, is_terminal, no_color)
        }
    }
}

impl OutputOptions {
    /// These options with [`ColorMode::Auto`] decided once, for stdout and
    /// the environment as they are now: `Always` on a terminal with
    /// `NO_COLOR` unset, `Never` otherwise. An explicit mode is kept.
    ///
    /// A run that prints many messages calls this once at its start, so the
    /// terminal is not asked again for every message.
    ///
    /// # Side effects
    ///
    /// For `Auto`, reads `isatty(STDOUT_FILENO)` and `NO_COLOR`.
    #[must_use]
    pub fn resolved(self) -> Self {
        self.resolved_with(stdout_color_probe)
    }

    /// [`Self::resolved`] with the terminal and `NO_COLOR` answered by
    /// `probe`, which is asked at most once and only for `Auto`.
    #[must_use]
    pub(crate) fn resolved_with(mut self, probe: impl FnOnce() -> (bool, bool)) -> Self {
        self.color = if use_color(self.color, probe) {
            ColorMode::Always
        } else {
            ColorMode::Never
        };
        self
    }
}

/// Whether a stream gets ANSI color codes: the one rule for the message
/// lines on stdout and the log lines on stderr.
///
/// `Always` and `Never` are the operator's explicit choice (`--color`,
/// `[display] color`) and win over everything, as <https://no-color.org>
/// asks of a command-line option. `Auto` colors only a terminal, and only
/// while `NO_COLOR` is unset: journald, `docker logs`, a pipe and a file
/// are not terminals, and an escape sequence written there reaches whoever
/// reads the text as `[2m` and `[32m`.
///
/// # Arguments
///
/// * `mode` — the color mode asked for.
/// * `is_terminal` — whether the stream is a terminal.
/// * `no_color` — whether `NO_COLOR` asks for no color
///   ([`no_color_requested`]).
#[must_use]
pub fn color_enabled(mode: ColorMode, is_terminal: bool, no_color: bool) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => is_terminal && !no_color,
    }
}

/// Whether the log lines on stderr get ANSI color codes.
///
/// The log has no option of its own: `--color` and `[display] color` set
/// the message lines, and the log is set up before the configuration file
/// is read, so a key could not reach it. It follows [`color_enabled`] in
/// `Auto` mode for its own stream.
#[must_use]
pub fn log_color_enabled(stderr_is_terminal: bool, no_color: bool) -> bool {
    color_enabled(ColorMode::Auto, stderr_is_terminal, no_color)
}

/// [`log_color_enabled`] for this process's stderr and environment.
///
/// # Side effects
///
/// Reads whether stderr is a terminal and the `NO_COLOR` environment
/// variable.
#[must_use]
pub fn stderr_log_color() -> bool {
    use std::io::IsTerminal as _;
    log_color_enabled(
        std::io::stderr().is_terminal(),
        no_color_requested(std::env::var_os("NO_COLOR").as_deref()),
    )
}

/// The one tracing subscriber that writes sipnab's log lines to stderr, for
/// the run and for its scanner-kill worker process, which shares the run's
/// stderr.
///
/// `log_internal_errors(false)` is the reason this is one function. When a
/// log line cannot be written, tracing-subscriber's `fmt()` builder reports
/// that by default with `eprintln!` to the same stderr, and `eprintln!`
/// panics when its own write fails: a stderr pipe whose reader has gone
/// (`2>&1 | head`) or a full disk turned the first log line after that into
/// a crash. The line is lost either way. tests/closed_stderr_test.rs refuses
/// any tracing fmt builder in `src/` that does not set it.
///
/// # Arguments
///
/// * `filter` — which events reach stderr.
///
/// A log line may quote captured text, so it is written as a terminal may
/// show it, and so that the text cannot pass for an event of its own
/// (`LogStderr`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn stderr_log_subscriber(
    filter: tracing_subscriber::EnvFilter,
) -> impl tracing::Subscriber + Send + Sync + 'static {
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(LogToStderr)
        // Color only on a terminal with NO_COLOR unset. The subscriber's own
        // default reads NO_COLOR alone, so journald, `docker logs` and a pipe
        // stored the escape sequences.
        .with_ansi(stderr_log_color())
        .log_internal_errors(false)
        .with_target(true)
        .compact()
        .finish()
}

/// Makes the [`LogStderr`] of each log event.
#[cfg(not(target_arch = "wasm32"))]
struct LogToStderr;

#[cfg(not(target_arch = "wasm32"))]
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogToStderr {
    type Writer = LogStderr<std::io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        LogStderr {
            to: std::io::stderr(),
            alert: false,
        }
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        LogStderr {
            to: std::io::stderr(),
            alert: meta.target() == crate::security::alerting::ALERT_TARGET,
        }
    }
}

/// Standard error for one log event, written as a terminal may show it and as
/// one event (`crate::text::one_log_event`). The subscriber writes an ESC
/// inside a value as text, and leaves a CR, BEL's neighbors SO and SI, the
/// bidi controls and line ends as they are.
#[cfg(not(target_arch = "wasm32"))]
struct LogStderr<W> {
    /// Where the event goes.
    to: W,
    /// Whether it is one of sipnab's alerts, by its target.
    alert: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl<W: Write> Write for LogStderr<W> {
    /// Takes all of `buf`: the subscriber hands over one whole line at once.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match std::str::from_utf8(buf) {
            Ok(event) => {
                let event = crate::text::terminal_log(event);
                self.to
                    .write_all(crate::text::one_log_event(&event, self.alert).as_bytes())?;
            }
            Err(_) => self.to.write_all(buf)?,
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.to.flush()
    }
}

/// Whether a `NO_COLOR` value asks for no color: set and not empty
/// (<https://no-color.org>). `NO_COLOR=` is the same as unset.
///
/// # Arguments
///
/// * `value` — the variable's value, `None` when it is unset.
#[must_use]
pub fn no_color_requested(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests for the formatter: color selection, delta-time,
/// truncation, proto-number annotation, and show-empty semantics.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::TransportProto;
    use crate::sip::parser::parse_sip;
    use std::net::{IpAddr, Ipv4Addr};

    type TestError = Box<dyn std::error::Error>;

    /// The loopback IPv4 address used for all synthetic messages.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed timestamp (2024-06-15 12:00:00 UTC) for determinism.
    fn ts() -> Result<DateTime<Utc>, TestError> {
        chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or_else(|| "2024-06-15T12:00:00Z is a valid timestamp".into())
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// Parse a minimal bodyless INVITE request.
    fn make_invite() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: cli-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE: {e:?}"))?)
    }

    /// Parse a 503 Service Unavailable response (error-color path).
    fn make_error_response() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "SIP/2.0 503 Service Unavailable",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                "Call-ID: cli-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse response: {e:?}"))?)
    }

    /// Parse a bodyless OPTIONS keepalive request.
    fn make_options() -> Result<SipMessage, TestError> {
        // A bodyless request, like the OPTIONS keepalives in a real trace.
        let raw = build_sip(
            "OPTIONS sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKopt",
                "From: <sip:alice@example.com>;tag=opt1",
                "To: <sip:bob@example.com>",
                "Call-ID: options-keepalive@example.com",
                "CSeq: 42 OPTIONS",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse OPTIONS: {e:?}"))?)
    }

    // Regression: `--show-empty` was a dead flag. Bodyless messages (every
    // response, OPTIONS, REGISTER, ACK, BYE, in-dialog SUBSCRIBE) could only
    // ever show their one-line summary — the raw header block was hard-blocked
    // regardless of the flag, so From/To/Call-ID/CSeq/Via were unreachable in
    // `-N` output. show_empty must actually reveal those headers.
    /// With `show_empty`, bodyless messages print their full header block.
    #[test]
    fn show_empty_reveals_headers_of_bodyless_messages() -> Result<(), TestError> {
        for msg in [make_options()?, make_error_response()?] {
            let opts = OutputOptions {
                color: ColorMode::Never,
                show_empty: true,
                ..Default::default()
            };
            let out = format_sip_message(&msg, &opts, None);
            assert!(
                out.contains("Call-ID:") && out.contains("CSeq:"),
                "show_empty must print the full header block of a bodyless \
                 message, but got only:\n{out}"
            );
        }
        Ok(())
    }

    // The terse default (no --show-empty) still shows only the summary line for
    // bodyless messages — no wall of headers for every OPTIONS keepalive.
    /// Without `show_empty`, bodyless messages stay a one-line summary.
    #[test]
    fn bodyless_messages_stay_terse_without_show_empty() -> Result<(), TestError> {
        let opts = OutputOptions {
            color: ColorMode::Never,
            show_empty: false,
            ..Default::default()
        };
        let out = format_sip_message(&make_options()?, &opts, None);
        assert!(
            out.contains("OPTIONS") && !out.contains("Call-ID:"),
            "without show_empty a bodyless message must be one line only, \
             got:\n{out}"
        );
        Ok(())
    }

    /// A message that was never on a wire says so on the summary line.
    ///
    /// `TK7`: uprobe plaintext arrives with no packet behind it. The summary
    /// line renders `src:port -> dst:port` regardless — `0.0.0.0:0` for a
    /// tracefs read, a real tuple when the eBPF backend paired one — and an
    /// operator reading `0.0.0.0:0 -> 0.0.0.0:0 INVITE TCP` has no way to tell
    /// a uprobe read from a capture whose addressing sipnab failed to parse.
    ///
    /// Marked only when the origin is NOT the wire, deliberately: every
    /// ordinary capture would otherwise gain a constant token on every line,
    /// and the fact worth reporting is the exception. The spelling is
    /// `InputOrigin::as_str`, so this line and the `--json` field cannot
    /// disagree about the same message.
    #[test]
    fn a_message_that_was_never_on_a_wire_is_labeled_on_the_summary_line() -> Result<(), TestError>
    {
        use crate::capture::parse::InputOrigin;

        let opts = OutputOptions {
            color: ColorMode::Never,
            show_empty: false,
            ..Default::default()
        };

        let mut msg = make_options()?;
        msg.input_origin = Some(InputOrigin::Uprobe);
        let marked = format_sip_message(&msg, &opts, None);
        assert!(
            marked
                .lines()
                .next()
                .is_some_and(|l| l.contains("origin=uprobe")),
            "a uprobe read must be labeled on the summary line, or it reads as \
             a wire capture with unparsed addressing:\n{marked}"
        );

        msg.input_origin = Some(InputOrigin::Hep);
        let hep = format_sip_message(&msg, &opts, None);
        assert!(
            hep.lines().next().is_some_and(|l| l.contains("origin=hep")),
            "HEP addressing is asserted by a remote sender, not observed, and \
             the line must say so:\n{hep}"
        );

        for wire in [None, Some(InputOrigin::Wire)] {
            msg.input_origin = wire;
            let plain = format_sip_message(&msg, &opts, None);
            assert!(
                !plain.contains("origin="),
                "an ordinary wire capture must be unchanged, or every existing \
                 line grows a constant token:\n{plain}"
            );
        }
        Ok(())
    }

    /// An INVITE with `Always` color carries green + reset ANSI codes and
    /// the src -> dst line.
    #[test]
    fn format_invite_with_color() -> Result<(), TestError> {
        let msg = make_invite()?;
        let opts = OutputOptions {
            color: ColorMode::Always,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);

        assert!(output.contains("INVITE"), "should contain INVITE");
        assert!(output.contains(GREEN), "should contain green ANSI code");
        assert!(output.contains(RESET), "should contain reset code");
        assert!(
            output.contains("127.0.0.1:5060"),
            "should contain source address"
        );
        assert!(output.contains("->"), "should contain arrow");
        Ok(())
    }

    /// `Never` color mode emits no ANSI escapes at all.
    #[test]
    fn format_no_color() -> Result<(), TestError> {
        let msg = make_invite()?;
        let opts = OutputOptions {
            color: ColorMode::Never,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);

        assert!(output.contains("INVITE"), "should contain INVITE");
        assert!(
            !output.contains('\x1b'),
            "should not contain ANSI escape codes"
        );
        Ok(())
    }

    /// A 503 response is rendered bold red.
    #[test]
    fn format_error_response_bold_red() -> Result<(), TestError> {
        let msg = make_error_response()?;
        let opts = OutputOptions {
            color: ColorMode::Always,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);

        assert!(output.contains("503"), "should contain status code");
        assert!(
            output.contains(BOLD_RED),
            "should contain bold red for error response"
        );
        Ok(())
    }

    /// A `payload_limit` that lands mid-way through a multibyte UTF-8
    /// character truncates at the previous character boundary instead of
    /// panicking on a byte slice.
    #[test]
    fn payload_limit_mid_utf8_truncates_at_boundary() -> Result<(), TestError> {
        let body = "média=é".repeat(8);
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: utf8-truncate-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
                &format!("Content-Length: {}", body.len()),
            ],
            body.as_bytes(),
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        // Aim the limit one byte into the first 'é' of the body so the cut
        // point is guaranteed to be inside a multibyte character.
        let raw_str = String::from_utf8_lossy(&msg.raw).into_owned();
        let limit = raw_str.find('é').ok_or("body contains é")? + 1;
        let opts = OutputOptions {
            color: ColorMode::Never,
            payload_limit: Some(limit),
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);

        assert!(
            output.contains("[truncated]"),
            "expected [truncated] marker, got: {output}"
        );
        assert!(
            !output.contains('\u{FFFD}'),
            "truncation must not split a UTF-8 sequence"
        );
        Ok(())
    }

    /// `payload_limit` truncates the raw dump and appends `[truncated]`.
    #[test]
    fn payload_limit_truncates() -> Result<(), TestError> {
        let body = b"v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\ns=-\r\n";
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: truncate-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
                &format!("Content-Length: {}", body.len()),
            ],
            body,
        );
        let msg = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let opts = OutputOptions {
            color: ColorMode::Never,
            payload_limit: Some(20),
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);

        assert!(
            output.contains("[truncated]"),
            "should contain truncation marker"
        );
        Ok(())
    }

    /// Delta-time mode renders `+1.500s` for a 1500 ms gap.
    #[test]
    fn delta_time_format() -> Result<(), TestError> {
        let msg = make_invite()?;
        let prev = ts()? - chrono::TimeDelta::milliseconds(1500);
        let opts = OutputOptions {
            color: ColorMode::Never,
            delta_time: true,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, Some(prev));

        assert!(
            output.contains("+1.500s"),
            "should show delta time: got {output}"
        );
        Ok(())
    }

    /// `show_proto_number` renders `UDP(17)` after the transport tag.
    #[test]
    fn proto_number_appended_to_transport_tag() -> Result<(), TestError> {
        let msg = make_invite()?;
        let opts = OutputOptions {
            color: ColorMode::Never,
            show_proto_number: true,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);
        // UDP transport → IANA number 17, rendered adjacent to the tag.
        assert!(
            output.contains("UDP(17)"),
            "should annotate transport with proto number: got {output}"
        );
        Ok(())
    }

    /// The default renders a bare `UDP` tag with no proto number.
    #[test]
    fn proto_number_off_by_default() -> Result<(), TestError> {
        let msg = make_invite()?;
        let opts = OutputOptions {
            color: ColorMode::Never,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);
        assert!(
            output.contains("UDP") && !output.contains("UDP("),
            "default must show bare transport tag: got {output}"
        );
        Ok(())
    }

    /// The proto-number annotation lands after the method's ANSI reset,
    /// never inside the color span.
    #[test]
    fn proto_number_with_color_stays_outside_reset() -> Result<(), TestError> {
        // Adversarial: the number must not land inside the ANSI color span
        // for the method, which would corrupt the escape sequence.
        let msg = make_invite()?;
        let opts = OutputOptions {
            color: ColorMode::Always,
            show_proto_number: true,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);
        assert!(output.contains("UDP(17)"), "got {output}");
        // The transport annotation sits after the method's RESET.
        let reset_pos = output.find(RESET).ok_or("reset present")?;
        let tag_pos = output.find("UDP(17)").ok_or("tag present")?;
        assert!(tag_pos > reset_pos, "transport tag must follow reset");
        Ok(())
    }

    /// A negative sub-second delta (previous message is newer than the
    /// current one, e.g. out-of-order capture) keeps its negative sign.
    #[test]
    fn delta_time_negative_sub_second_keeps_sign() -> Result<(), TestError> {
        let msg = make_invite()?;
        // prev is 500 ms *after* msg.timestamp → delta is -500 ms.
        let prev = ts()? + chrono::TimeDelta::milliseconds(500);
        let opts = OutputOptions {
            color: ColorMode::Never,
            delta_time: true,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, Some(prev));

        assert!(
            output.contains("-0.500s"),
            "negative sub-second delta must keep its sign: got {output}"
        );
        Ok(())
    }

    /// Delta-time with no previous message renders `+0.000s`.
    #[test]
    fn delta_time_no_previous() -> Result<(), TestError> {
        let msg = make_invite()?;
        let opts = OutputOptions {
            color: ColorMode::Never,
            delta_time: true,
            ..Default::default()
        };
        let output = format_sip_message(&msg, &opts, None);

        assert!(
            output.contains("+0.000s"),
            "should show zero delta when no previous"
        );
        Ok(())
    }
}

/// SDP-LABEL2: a message that carries SDP is labeled `(SDP)` here, by
/// `SipMessage::label`.
#[cfg(test)]
mod sdp_label_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    #[test]
    fn a_printed_message_marks_sdp() -> Result<(), TestError> {
        let (offer, answer) = crate::test_utils::sdp_offer_and_answer("print-sdp")?;
        let opts = OutputOptions {
            color: ColorMode::Never,
            ..OutputOptions::default()
        };
        let line = format_sip_message(&offer, &opts, None);
        assert!(line.contains("INVITE (SDP)"), "{line}");
        let line = format_sip_message(&answer, &opts, None);
        assert!(line.contains("200 OK (SDP)"), "{line}");
        Ok(())
    }
}

/// Tests for [`color_enabled`], [`log_color_enabled`] and
/// [`no_color_requested`]: when a stream gets ANSI color codes.
#[cfg(test)]
mod color_rule_tests {
    use super::*;

    /// A pipe, a file or the journal is not a terminal: `auto` writes no
    /// color there, which is what `2>&1 | cat` and journald read.
    #[test]
    fn auto_color_is_off_when_the_stream_is_not_a_terminal() {
        assert!(
            !color_enabled(ColorMode::Auto, false, false),
            "auto on a pipe writes no color"
        );
    }

    /// A terminal with `NO_COLOR` unset is the one place `auto` colors.
    #[test]
    fn auto_color_is_on_for_a_terminal_without_no_color() {
        assert!(
            color_enabled(ColorMode::Auto, true, false),
            "auto on a terminal colors"
        );
    }

    /// `NO_COLOR` turns `auto` off on a terminal too (<https://no-color.org>).
    #[test]
    fn no_color_turns_auto_off_on_a_terminal() {
        assert!(
            !color_enabled(ColorMode::Auto, true, true),
            "NO_COLOR turns auto off"
        );
    }

    /// An explicit `always` is a per-run request and wins over `NO_COLOR`
    /// and a pipe, as no-color.org asks of a command-line option.
    #[test]
    fn always_colors_a_pipe_even_under_no_color() {
        assert!(
            color_enabled(ColorMode::Always, false, true),
            "always wins over NO_COLOR and a pipe"
        );
    }

    /// `never` writes no color on a terminal with `NO_COLOR` unset.
    #[test]
    fn never_writes_no_color_on_a_terminal() {
        assert!(
            !color_enabled(ColorMode::Never, true, false),
            "never wins over a terminal"
        );
    }

    /// Log lines color only on a terminal with `NO_COLOR` unset: every one
    /// of the four combinations.
    #[test]
    fn log_lines_color_only_on_a_terminal_without_no_color() {
        assert!(log_color_enabled(true, false), "terminal, NO_COLOR unset");
        assert!(!log_color_enabled(false, false), "pipe or journal");
        assert!(!log_color_enabled(true, true), "terminal under NO_COLOR");
        assert!(!log_color_enabled(false, true), "pipe under NO_COLOR");
    }

    /// `NO_COLOR` counts only when set to a non-empty value; `NO_COLOR=`
    /// is the same as unset.
    #[test]
    fn an_empty_no_color_is_the_same_as_unset() {
        use std::ffi::OsStr;
        assert!(!no_color_requested(None), "unset asks for nothing");
        assert!(
            !no_color_requested(Some(OsStr::new(""))),
            "empty is the same as unset"
        );
        assert!(
            no_color_requested(Some(OsStr::new("1"))),
            "1 asks for no color"
        );
        assert!(
            no_color_requested(Some(OsStr::new("0"))),
            "any non-empty value"
        );
    }
}

/// Tests for [`use_color`] and [`OutputOptions::resolved_with`]: the terminal
/// and `NO_COLOR` are read once per run, not once per printed message.
#[cfg(test)]
mod color_once_tests {
    use super::*;
    use std::cell::Cell;

    /// A probe answering `answer` that counts how often it is asked.
    fn counting(calls: &Cell<u32>, answer: (bool, bool)) -> impl FnOnce() -> (bool, bool) + '_ {
        move || {
            calls.set(calls.get() + 1);
            answer
        }
    }

    #[test]
    fn always_colors_without_asking_the_terminal() {
        let calls = Cell::new(0);
        assert!(
            use_color(ColorMode::Always, counting(&calls, (false, true))),
            "--color always colors whatever the stream is"
        );
        assert_eq!(
            calls.get(),
            0,
            "an explicit mode must not probe the terminal"
        );
    }

    #[test]
    fn never_does_not_color_and_does_not_ask_the_terminal() {
        let calls = Cell::new(0);
        assert!(
            !use_color(ColorMode::Never, counting(&calls, (true, false))),
            "--color never writes no escape codes"
        );
        assert_eq!(
            calls.get(),
            0,
            "an explicit mode must not probe the terminal"
        );
    }

    #[test]
    fn auto_colors_a_terminal_with_no_color_unset() {
        let calls = Cell::new(0);
        assert!(
            use_color(ColorMode::Auto, counting(&calls, (true, false))),
            "auto colors a terminal"
        );
        assert_eq!(calls.get(), 1, "auto asks the terminal exactly once");
    }

    #[test]
    fn auto_does_not_color_a_pipe() {
        let calls = Cell::new(0);
        assert!(
            !use_color(ColorMode::Auto, counting(&calls, (false, false))),
            "auto writes no color to a pipe or file"
        );
        assert_eq!(calls.get(), 1, "auto asks the terminal exactly once");
    }

    #[test]
    fn auto_does_not_color_a_terminal_when_no_color_is_set() {
        let calls = Cell::new(0);
        assert!(
            !use_color(ColorMode::Auto, counting(&calls, (true, true))),
            "NO_COLOR turns auto color off on a terminal"
        );
    }

    #[test]
    fn resolving_auto_on_a_terminal_gives_always() {
        let calls = Cell::new(0);
        let opts = OutputOptions::default().resolved_with(counting(&calls, (true, false)));
        assert_eq!(
            opts.color,
            ColorMode::Always,
            "auto on a terminal is always"
        );
        assert_eq!(calls.get(), 1, "resolving asks the terminal once");
    }

    #[test]
    fn resolving_auto_on_a_pipe_gives_never() {
        let calls = Cell::new(0);
        let opts = OutputOptions::default().resolved_with(counting(&calls, (false, false)));
        assert_eq!(opts.color, ColorMode::Never, "auto on a pipe is never");
        assert_eq!(calls.get(), 1, "resolving asks the terminal once");
    }

    #[test]
    fn resolving_auto_with_no_color_set_gives_never() {
        let calls = Cell::new(0);
        let opts = OutputOptions::default().resolved_with(counting(&calls, (true, true)));
        assert_eq!(
            opts.color,
            ColorMode::Never,
            "NO_COLOR on a terminal is never"
        );
    }

    #[test]
    fn resolving_an_explicit_mode_keeps_it_without_asking() {
        for mode in [ColorMode::Always, ColorMode::Never] {
            let calls = Cell::new(0);
            let opts = OutputOptions {
                color: mode,
                ..OutputOptions::default()
            }
            .resolved_with(counting(&calls, (true, true)));
            assert_eq!(opts.color, mode, "an explicit {mode:?} is kept");
            assert_eq!(
                calls.get(),
                0,
                "an explicit {mode:?} must not probe the terminal"
            );
        }
    }

    #[test]
    fn resolving_keeps_every_other_option() {
        let before = OutputOptions {
            color: ColorMode::Auto,
            delta_time: true,
            payload_limit: Some(17),
            show_empty: false,
            show_proto_number: true,
        };
        let after = before.clone().resolved_with(|| (false, false));
        assert!(after.delta_time, "delta_time is kept");
        assert_eq!(after.payload_limit, Some(17), "payload_limit is kept");
        assert!(!after.show_empty, "show_empty is kept");
        assert!(after.show_proto_number, "show_proto_number is kept");
    }

    /// The batch runner resolves its options once, where it takes them from
    /// the plan. The runner itself cannot be built in a unit test (it starts
    /// the companion servers and takes over the kill worker), and what the
    /// call saves, an `isatty` per printed message, is not visible in the
    /// output; so the conversion is tested above and this holds the one call
    /// site by its text.
    #[test]
    fn the_batch_runner_resolves_its_output_options_once() {
        let batch = include_str!("../app/batch.rs");
        assert_eq!(
            batch
                .matches("let output_opts = batch.output_opts.resolved();")
                .count(),
            1,
            "BatchRunner::new must resolve the plan's output options"
        );
    }

    #[test]
    fn resolving_twice_asks_the_terminal_once() {
        let calls = Cell::new(0);
        let once = OutputOptions::default().resolved_with(counting(&calls, (true, false)));
        let twice = once.resolved_with(counting(&calls, (false, false)));
        assert_eq!(twice.color, ColorMode::Always, "the first answer stands");
        assert_eq!(
            calls.get(),
            1,
            "a resolved mode is explicit and is not probed again"
        );
    }

    #[test]
    fn a_resolved_mode_prints_what_the_unresolved_mode_printed()
    -> Result<(), Box<dyn std::error::Error>> {
        let (offer, _) = crate::test_utils::sdp_offer_and_answer("color-once")?;
        for (terminal, no_color, explicit) in [
            (true, false, ColorMode::Always),
            (false, false, ColorMode::Never),
            (true, true, ColorMode::Never),
        ] {
            let resolved = OutputOptions::default().resolved_with(|| (terminal, no_color));
            let direct = OutputOptions {
                color: explicit,
                ..OutputOptions::default()
            };
            assert_eq!(
                format_sip_message(&offer, &resolved, None),
                format_sip_message(&offer, &direct, None),
                "terminal={terminal} no_color={no_color} prints as {explicit:?}"
            );
        }
        Ok(())
    }
}

/// Tests for [`write_clock`]: the time at the head of each printed message
/// line is what chrono's `%H:%M:%S%.3f` printed, written without a format
/// string being parsed for every message.
#[cfg(test)]
mod clock_tests {
    use super::*;
    use chrono::TimeZone as _;

    type TestError = Box<dyn std::error::Error>;

    /// The clock as chrono spells it: the reference.
    fn chrono_clock(ts: &DateTime<Utc>) -> String {
        ts.format("%H:%M:%S%.3f").to_string()
    }

    /// `write_clock` on its own.
    fn clock(ts: &DateTime<Utc>) -> String {
        let mut out = String::new();
        write_clock(&mut out, ts);
        out
    }

    /// A timestamp at `secs` seconds past the epoch plus `nanos`.
    fn at(secs: i64, nanos: u32) -> Result<DateTime<Utc>, TestError> {
        Utc.timestamp_opt(secs, nanos)
            .single()
            .ok_or_else(|| format!("{secs}.{nanos} is a valid timestamp").into())
    }

    #[test]
    fn midnight_is_all_zeros() -> Result<(), TestError> {
        assert_eq!(clock(&at(0, 0)?), "00:00:00.000", "the epoch");
        Ok(())
    }

    #[test]
    fn the_last_millisecond_of_a_day() -> Result<(), TestError> {
        assert_eq!(
            clock(&at(86_399, 999_999_999)?),
            "23:59:59.999",
            "milliseconds truncate"
        );
        Ok(())
    }

    #[test]
    fn sub_millisecond_digits_are_dropped_not_rounded() -> Result<(), TestError> {
        assert_eq!(
            clock(&at(3_661, 1_999_999)?),
            "01:01:01.001",
            "1.999999 ms prints as 001"
        );
        Ok(())
    }

    #[test]
    fn a_leap_second_prints_as_chrono_prints_it() -> Result<(), TestError> {
        // chrono represents a leap second as nanoseconds past 1_000_000_000.
        let leap = chrono::NaiveDate::from_ymd_opt(2016, 12, 31)
            .and_then(|d| d.and_hms_nano_opt(23, 59, 59, 1_500_000_000))
            .ok_or("a valid leap second")?
            .and_utc();
        assert_eq!(clock(&leap), chrono_clock(&leap), "leap second");
        Ok(())
    }

    #[test]
    fn every_millisecond_of_one_second_matches_chrono() -> Result<(), TestError> {
        for ms in 0..1000 {
            let ts = at(1_718_452_800 + 37, ms * 1_000_000 + 123)?;
            assert_eq!(clock(&ts), chrono_clock(&ts), "millisecond {ms}");
        }
        Ok(())
    }

    #[test]
    fn every_second_of_one_day_matches_chrono() -> Result<(), TestError> {
        for s in 0..86_400 {
            let ts = at(1_718_409_600 + s, 456_789_000)?;
            assert_eq!(clock(&ts), chrono_clock(&ts), "second {s} of the day");
        }
        Ok(())
    }

    #[test]
    fn dates_before_the_epoch_and_far_ahead_match_chrono() -> Result<(), TestError> {
        for secs in [-1, -86_401, -2_208_988_800, 4_102_444_800, 253_402_300_799] {
            let ts = at(secs, 987_654_321)?;
            assert_eq!(clock(&ts), chrono_clock(&ts), "timestamp {secs}");
        }
        Ok(())
    }

    #[test]
    fn the_clock_is_appended_after_what_the_line_holds() -> Result<(), TestError> {
        let mut out = String::from("x ");
        write_clock(&mut out, &at(45_296, 789_000_000)?);
        assert_eq!(out, "x 12:34:56.789", "appended, nothing replaced");
        Ok(())
    }

    #[test]
    fn writing_the_clock_allocates_nothing_into_a_sized_line() -> Result<(), TestError> {
        let ts = at(45_296, 789_000_000)?;
        let mut out = String::with_capacity(64);
        let (allocations, ()) =
            crate::test_alloc::allocations_during(|| write_clock(&mut out, &ts));
        assert_eq!(out, "12:34:56.789", "the clock");
        assert_eq!(
            allocations, 0,
            "the clock must be written without a temporary String"
        );
        Ok(())
    }

    #[test]
    fn a_printed_line_starts_with_the_clock() -> Result<(), TestError> {
        let (offer, _) = crate::test_utils::sdp_offer_and_answer("clock-line")?;
        let opts = OutputOptions {
            color: ColorMode::Never,
            ..OutputOptions::default()
        };
        let line = format_sip_message(&offer, &opts, None);
        let want = chrono_clock(&offer.timestamp);
        assert!(
            line.starts_with(&format!("{want} ")),
            "{line:?} starts with {want:?}"
        );
        Ok(())
    }

    #[test]
    fn a_body_that_is_not_utf8_prints_with_replacement_characters() -> Result<(), TestError> {
        let (mut offer, _) = crate::test_utils::sdp_offer_and_answer("lossy-body")?;
        let mut raw = offer.raw.to_vec();
        raw.extend_from_slice(b"a=x-bad:\xff\xfe\r\n");
        offer.raw = raw.into();
        let opts = OutputOptions {
            color: ColorMode::Never,
            ..OutputOptions::default()
        };
        let line = format_sip_message(&offer, &opts, None);
        assert!(
            line.contains("a=x-bad:\u{fffd}\u{fffd}"),
            "invalid bytes print as U+FFFD: {line:?}"
        );
        Ok(())
    }
}
