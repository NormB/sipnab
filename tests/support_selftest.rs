// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Self-tests for the shared test-support `normalize()` helper (M1/T1.1), for
//! `source_scan::production_source()`, and for `ports::refused_tcp_port()`.
//!
//! TDD: these are written against a stubbed `normalize` (red), then the real
//! implementation makes them pass (green). Per the repo TDD rule, edge cases
//! cover empty input, backslashes, NUL bytes, and multiple tokens per line.

#[path = "support/mod.rs"]
mod support;

#[path = "support/source_scan.rs"]
mod source_scan;

#[path = "support/ports.rs"]
mod ports;

#[path = "support/tracked.rs"]
mod tracked;

#[path = "support/tool_counts.rs"]
mod tool_counts;

use source_scan::production_source;
use support::normalize;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// An RFC3339 Z-suffixed timestamp is replaced with `<TS>`.
#[test]
fn scrubs_rfc3339_timestamp() -> Result<(), TestError> {
    assert_eq!(normalize("at 2024-06-15T12:00:00Z done")?, "at <TS> done");
    Ok(())
}

/// A timestamp with fractional seconds and a numeric offset is fully replaced with `<TS>`.
#[test]
fn scrubs_timestamp_with_fraction_and_offset() -> Result<(), TestError> {
    assert_eq!(normalize("2024-06-15T12:00:00.123456+02:00")?, "<TS>");
    Ok(())
}

/// A fail2ban-style space-separated timestamp is replaced with `<TS>`.
#[test]
fn scrubs_space_separated_timestamp() -> Result<(), TestError> {
    // fail2ban-style "%Y-%m-%d %H:%M:%S".
    assert_eq!(normalize("ban 2024-06-15 12:00:00 ip")?, "ban <TS> ip");
    Ok(())
}

/// Second and millisecond durations (with or without a space) become `<DUR>`.
#[test]
fn scrubs_durations_with_units() -> Result<(), TestError> {
    assert_eq!(
        normalize("setup 1.234s and 12.3 ms")?,
        "setup <DUR> and <DUR>"
    );
    Ok(())
}

/// A `/tmp/...` path is replaced with `<TMP>`.
#[test]
fn scrubs_temp_paths() -> Result<(), TestError> {
    assert_eq!(
        normalize("wrote /tmp/abc123/out.pcap ok")?,
        "wrote <TMP> ok"
    );
    Ok(())
}

/// ...and so is a path under the temp directory this platform ACTUALLY uses.
///
/// The case above is the only one that existed, and it is the one that works
/// everywhere, so it could never fail: on Linux `temp_dir()` IS `/tmp`, and on
/// macOS `$TMPDIR` is a per-user launchd directory under `/var/folders/` that
/// the `/tmp/`-only pattern did not match at all. A test binary writing to
/// `std::env::temp_dir()` -- which is what every helper in `support/mod.rs`
/// does, `discard_coverage_profile` included -- therefore had its paths pass
/// through `normalize()` untouched here while being scrubbed in CI.
///
/// Written against the platform's own answer rather than a literal so it
/// asserts the property ("whatever this platform hands out is scrubbed")
/// instead of re-stating one platform's answer, which is the defect it
/// replaces.
///
/// The pid in the file name is what `tests/temp_path_isolation_test.rs`
/// requires. Nothing here creates the file — it only formats the path into a
/// string — but the gate cannot see that, and a fixed name would be wrong the
/// moment someone added a write.
#[test]
fn scrubs_paths_under_the_platform_temp_directory() -> Result<(), TestError> {
    // Never created, only formatted, so one fixed name serves every process.
    let f = std::env::temp_dir().join("sipnab-selftest-unwritten.pcap");
    let line = format!("wrote {} ok", f.display());
    assert_eq!(
        normalize(&line)?,
        "wrote <TMP> ok",
        "normalize() left a real temp path in place; the determinism contract \
         does not hold on this platform. The path was {}",
        f.display()
    );
    Ok(())
}

/// `pid=N` and `PID: N` both normalize to `pid=<PID>`.
#[test]
fn scrubs_pids_any_case() -> Result<(), TestError> {
    assert_eq!(normalize("pid=12345")?, "pid=<PID>");
    assert_eq!(normalize("PID: 678")?, "pid=<PID>");
    Ok(())
}

/// Loopback IPv4/IPv6 ports become `<PORT>` while the host part is kept.
#[test]
fn scrubs_loopback_ports_keeping_host() -> Result<(), TestError> {
    assert_eq!(
        normalize("bound 127.0.0.1:54321")?,
        "bound 127.0.0.1:<PORT>"
    );
    assert_eq!(normalize("mcp [::1]:8731")?, "mcp [::1]:<PORT>");
    Ok(())
}

/// SIP URIs, version numbers, and codec clock-rates pass through unscrubbed.
#[test]
fn preserves_non_volatile_text() -> Result<(), TestError> {
    // SIP, version numbers, and codec clock-rates must NOT be scrubbed.
    let s = "INVITE sip:alice@example.com SIP/2.0 v0.4.2 PCMU/8000";
    assert_eq!(normalize(s)?, s);
    Ok(())
}

/// Normalizing an empty string yields an empty string.
#[test]
fn empty_input_is_empty() -> Result<(), TestError> {
    assert_eq!(normalize("")?, "");
    Ok(())
}

/// Backslashes (Windows paths) survive normalization unchanged.
#[test]
fn backslashes_are_preserved() -> Result<(), TestError> {
    let s = r"a\b\c windows\path";
    assert_eq!(normalize(s)?, s);
    Ok(())
}

/// An embedded NUL byte is preserved and does not panic the normalizer.
#[test]
fn nul_byte_is_preserved_without_panic() -> Result<(), TestError> {
    let out = normalize("a\u{0}b")?;
    assert!(out.contains('\u{0}'));
    assert_eq!(out, "a\u{0}b");
    Ok(())
}

/// `deterministic_env` stamps TZ=UTC, NO_COLOR=1, COLUMNS=120, LINES=40 onto a Command.
#[test]
fn deterministic_env_sets_contract_vars() -> Result<(), TestError> {
    use std::ffi::OsStr;
    let mut c = std::process::Command::new("true");
    support::deterministic_env(&mut c);
    let envs: std::collections::HashMap<_, _> = c
        .get_envs()
        .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned())))
        .collect();
    assert_eq!(
        envs.get(OsStr::new("TZ"))
            .ok_or("envs.get(OsStr::new(\"TZ\")) is None")?,
        "UTC"
    );
    assert_eq!(
        envs.get(OsStr::new("NO_COLOR"))
            .ok_or("envs.get(OsStr::new(\"NO_COLOR\")) is None")?,
        "1"
    );
    assert_eq!(
        envs.get(OsStr::new("COLUMNS"))
            .ok_or("envs.get(OsStr::new(\"COLUMNS\")) is None")?,
        "120"
    );
    assert_eq!(
        envs.get(OsStr::new("LINES"))
            .ok_or("envs.get(OsStr::new(\"LINES\")) is None")?,
        "40"
    );
    Ok(())
}

/// All volatile token classes on one line are scrubbed together in a single pass.
#[test]
fn multiple_tokens_on_one_line() -> Result<(), TestError> {
    let input = "2024-06-15T12:00:00Z call took 0.05s via 127.0.0.1:5060 pid=42 -> /tmp/x";
    assert_eq!(
        normalize(input)?,
        "<TS> call took <DUR> via 127.0.0.1:<PORT> pid=<PID> -> <TMP>",
    );
    Ok(())
}

include!("support/timeout.rs");
include!("support/drain.rs");

/// `test_timeout` scales deadlines, and refuses a scale that would zero them.
///
/// One test rather than three, deliberately: `cargo test` runs a binary's
/// tests in parallel, so three tests mutating the same environment variable
/// would race each other and pass or fail on scheduling. That is the same
/// class of bug the sanitizer job exists to find, and writing it into the
/// sanitizer job's own self-test would be a poor advertisement.
#[test]
fn timeout_scaling_contract() -> Result<(), TestError> {
    // SAFETY: the only test in this binary that touches this variable, so no
    // other thread can be reading it concurrently.
    let set = |v: Option<&str>| unsafe {
        match v {
            Some(v) => std::env::set_var("SIPNAB_TEST_TIMEOUT_SCALE", v),
            None => std::env::remove_var("SIPNAB_TEST_TIMEOUT_SCALE"),
        }
    };
    let secs = |d: std::time::Duration| d.as_secs();

    // Unset: used as written.
    set(None);
    assert_eq!(secs(test_timeout(15)), 15);

    // Set: multiplied. This is what keeps the sanitizer job's red meaning
    // "there is a race" rather than "the runner was slow".
    set(Some("12"));
    assert_eq!(secs(test_timeout(15)), 180);

    // Garbage, empty and zero all fall back to 1. A scale that silently read
    // as zero would collapse every deadline to an instant timeout -- the same
    // defect in the opposite direction, and one that would look like a flood
    // of real failures.
    for bad in ["0", "", "  ", "nope", "-3", "1.5"] {
        set(Some(bad));
        assert_eq!(
            secs(test_timeout(5)),
            5,
            "scale {bad:?} must fall back to 1, not zero the deadline"
        );
    }
    set(None);
    Ok(())
}

// ── production_source: where a source scan must stop reading ─────────

/// The ordinary shape: production code, then a `#[cfg(test)] mod tests`.
/// Everything before the attribute is kept, everything from it is dropped.
#[test]
fn production_source_cuts_at_the_test_module() -> Result<(), TestError> {
    let src = r"
pub fn handle() -> char { 'k' }

#[cfg(test)]
mod tests {
    fn t() -> char { 'z' }
}
";
    let prod = production_source(src);
    assert!(
        prod.contains("'k'"),
        "production code must survive: {prod:?}"
    );
    assert!(!prod.contains("'z'"), "test module must be cut: {prod:?}");
    Ok(())
}

/// The defect this rule was written for. A COMMENT that spells the attribute
/// is prose, not a test module, and must not end the scan — `src/tui/
/// dashboard.rs` mentions it on line 17 and truncated a 375-line view to 17.
#[test]
fn production_source_ignores_the_attribute_written_in_a_comment() -> Result<(), TestError> {
    let src = r"
// fixtures -- deliberately there rather than as a #[cfg(test)] import
pub fn handle() -> char { 'k' }

#[cfg(test)]
mod tests {
    fn t() -> char { 'z' }
}
";
    let prod = production_source(src);
    assert!(
        prod.contains("'k'"),
        "a comment naming the attribute must not stop the scan: {prod:?}"
    );
    assert!(!prod.contains("'z'"));
    Ok(())
}

/// A real `#[cfg(test)]` guarding a test-only IMPORT is not the test module.
/// `src/tui/controllers/mod.rs` has one on line 23, which cut a 1662-line
/// file to 22 lines and hid every key its dispatcher handles.
#[test]
fn production_source_steps_over_an_attribute_on_a_use() -> Result<(), TestError> {
    let src = r"
#[cfg(test)]
use crate::tui::clipboard::spawn_clipboard_copy;

pub fn handle() -> char { 'k' }

#[cfg(test)]
mod tests {
    fn t() -> char { 'z' }
}
";
    let prod = production_source(src);
    assert!(
        prod.contains("'k'"),
        "an attribute on a `use` must not stop the scan: {prod:?}"
    );
    assert!(!prod.contains("'z'"));
    Ok(())
}

/// The attribute also guards single statements and `thread_local!` counters
/// INSIDE production functions (`src/tui/call_list.rs`, `stream_list.rs`).
/// Stopping there would discard the rest of the function around it.
#[test]
fn production_source_steps_over_an_attribute_inside_a_function() -> Result<(), TestError> {
    let src = r"
pub fn render() -> char {
    #[cfg(test)]
    CALLS.with(|c| c.set(c.get() + 1));
    'k'
}

#[cfg(test)]
mod tests {
    fn t() -> char { 'z' }
}
";
    let prod = production_source(src);
    assert!(
        prod.contains("'k'"),
        "an attribute on a statement must not stop the scan: {prod:?}"
    );
    assert!(!prod.contains("'z'"));
    Ok(())
}

/// `#[cfg(test)] mod tests;` — attribute and item on one line, the form used
/// when the tests live in their own file.
#[test]
fn production_source_cuts_at_a_one_line_module_declaration() -> Result<(), TestError> {
    let src = r"
pub fn handle() -> char { 'k' }
#[cfg(test)]
mod tests;
";
    assert!(production_source(src).contains("'k'"));
    assert!(!production_source(src).contains("mod tests;"));
    Ok(())
}

/// Restricted visibility and further attributes between `#[cfg(test)]` and
/// the `mod` are still the test module: `pub(crate) mod test_support` is how
/// `src/tui/controllers/mod.rs` spells it.
#[test]
fn production_source_cuts_at_a_restricted_visibility_module() -> Result<(), TestError> {
    for decl in [
        "pub(crate) mod test_support {",
        "pub(in crate::tui) mod test_support {",
        "pub mod test_support {",
    ] {
        let src = format!(
            "pub fn handle() {{}}\n\n#[cfg(test)]\n#[allow(dead_code)]\n/// doc\n{decl}\n    fn t() {{}}\n}}\n"
        );
        let prod = production_source(&src);
        assert!(
            !prod.contains("test_support"),
            "{decl} is a test module and must be cut: {prod:?}"
        );
        assert!(prod.contains("handle"), "{decl}: {prod:?}");
    }
    Ok(())
}

/// A file with no test module is returned whole — the anti-vacuity direction.
/// A rule that trims something here would silently shorten every scan.
#[test]
fn production_source_keeps_a_file_with_no_test_module() -> Result<(), TestError> {
    let src = "pub fn handle() -> char { 'k' }\n";
    assert_eq!(production_source(src), src);
    assert_eq!(production_source(""), "");
    Ok(())
}

/// The result is a PREFIX, so its line count is the index of the cut and
/// callers can slice their own line vector with it.
#[test]
fn production_source_line_count_is_the_cut_index() -> Result<(), TestError> {
    let src = "a\nb\nc\n#[cfg(test)]\nmod tests {}\n";
    let prod = production_source(src);
    assert!(src.starts_with(prod), "must be a prefix of the input");
    assert_eq!(prod.lines().count(), 3);
    let all: Vec<&str> = src.lines().collect();
    assert_eq!(&all[..prod.lines().count()], &["a", "b", "c"]);
    Ok(())
}

// ── An out-of-line test module declared mid-file (item 4, 2026-11-26) ──
//
// `#[cfg(test)] mod x;` names a test module that lives in ANOTHER file. In
// the middle of a file it is a declaration, not the start of the test
// module, and code follows it: src/tui/mod.rs declares one on lines 67-68
// of 6,230, and the cut there hid every line after it from every gate.

/// The two-line form mid-file keeps every later production line.
#[test]
fn production_source_keeps_code_after_a_mid_file_test_module_declaration() {
    let src =
        "pub fn a() -> char { 'a' }\n#[cfg(test)]\nmod a_tests;\npub fn b() -> char { 'b' }\n";
    let prod = production_source(src);
    assert!(prod.contains("'a'"), "before the declaration: {prod:?}");
    assert!(prod.contains("'b'"), "after the declaration: {prod:?}");
}

/// The one-line form mid-file keeps every later production line.
#[test]
fn production_source_keeps_code_after_a_one_line_mid_file_declaration() {
    let src = "pub fn a() {}\n#[cfg(test)] mod a_tests;\npub fn b() -> char { 'b' }\n";
    assert!(
        production_source(src).contains("'b'"),
        "after the one-line declaration: {:?}",
        production_source(src)
    );
}

/// A restricted-visibility declaration mid-file keeps later lines.
#[test]
fn production_source_keeps_code_after_a_restricted_mid_file_declaration() {
    for decl in [
        "pub(crate) mod t;",
        "pub mod t;",
        "pub(in crate::tui) mod t;",
    ] {
        let src = format!("fn a() {{}}\n#[cfg(test)]\n{decl}\nfn b() -> char {{ 'b' }}\n");
        assert!(
            production_source(&src).contains("'b'"),
            "{decl}: {:?}",
            production_source(&src)
        );
    }
}

/// Attributes and doc comments between `#[cfg(test)]` and a mid-file
/// declaration are still stepped over, and later code is kept.
#[test]
fn production_source_keeps_code_after_an_attributed_mid_file_declaration() {
    let src = "fn a() {}\n#[cfg(test)]\n#[path = \"x_tests.rs\"]\n/// The tests.\nmod x_tests;\nfn b() -> char { 'b' }\n";
    let prod = production_source(src);
    assert!(
        prod.contains("'b'"),
        "after the attributed declaration: {prod:?}"
    );
    assert!(src.starts_with(prod), "still a prefix");
}

/// Several mid-file declarations in a row, then code: the code is kept.
#[test]
fn production_source_keeps_code_after_several_mid_file_declarations() {
    let src = "fn a() {}\n#[cfg(test)]\nmod one;\n#[cfg(test)]\nmod two;\nmod state;\nfn b() -> char { 'b' }\n";
    let prod = production_source(src);
    assert!(
        prod.contains("mod state;"),
        "the production module after: {prod:?}"
    );
    assert!(prod.contains("'b'"), "the code after: {prod:?}");
}

/// The inline test module after a mid-file declaration is still cut: the
/// cut moves to it, not to the declaration.
#[test]
fn production_source_cuts_the_inline_module_after_a_mid_file_declaration() {
    let src = "fn a() {}\n#[cfg(test)]\nmod a_tests;\nfn b() -> char { 'b' }\n\n#[cfg(test)]\nmod tests {\n    fn t() -> char { 'z' }\n}\n";
    let prod = production_source(src);
    assert!(prod.contains("'b'"), "code between: {prod:?}");
    assert!(!prod.contains("'z'"), "the inline module is cut: {prod:?}");
    assert!(
        prod.ends_with("'b' }\n\n"),
        "the cut is at the inline module: {prod:?}"
    );
}

/// A declaration followed only by blank lines and comments ends the file's
/// production part: the existing end-of-file form is unchanged.
#[test]
fn production_source_cuts_a_declaration_followed_only_by_comments() {
    let src = "fn a() -> char { 'a' }\n#[cfg(test)]\nmod tests;\n\n// The end.\n";
    let prod = production_source(src);
    assert!(prod.contains("'a'"), "production: {prod:?}");
    assert!(
        !prod.contains("mod tests;"),
        "the trailing declaration is cut: {prod:?}"
    );
}

/// Two trailing declarations: the cut is at the first.
#[test]
fn production_source_cuts_at_the_first_of_two_trailing_declarations() {
    let src = "fn a() {}\n#[cfg(test)]\nmod one;\n#[cfg(test)]\nmod two;\n";
    assert_eq!(production_source(src), "fn a() {}\n", "cut at the first");
}

/// An attribute on a `use` after a mid-file declaration does not end the
/// scan either, and the code after both is kept.
#[test]
fn production_source_keeps_code_after_a_declaration_and_a_test_use() {
    let src =
        "fn a() {}\n#[cfg(test)]\nmod a_tests;\n#[cfg(test)]\nuse x::y;\nfn b() -> char { 'b' }\n";
    assert!(
        production_source(src).contains("'b'"),
        "{:?}",
        production_source(src)
    );
}

/// The prefix property holds across a mid-file declaration: the line count
/// is still the cut index.
#[test]
fn production_source_line_count_holds_across_a_mid_file_declaration() {
    let src = "a\n#[cfg(test)]\nmod t;\nb\n#[cfg(test)]\nmod tests {}\n";
    let prod = production_source(src);
    assert!(src.starts_with(prod), "a prefix");
    assert_eq!(prod.lines().count(), 4, "lines a, the declaration, b");
}

/// A `mod` with a body after `#[cfg(test)]` is the test module even when
/// production-looking text follows inside it.
#[test]
fn production_source_still_cuts_an_inline_module_mid_file() {
    let src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() -> char { 'z' }\n}\nfn b() -> char { 'b' }\n";
    let prod = production_source(src);
    assert!(!prod.contains("'z'"), "the inline module is cut: {prod:?}");
}

/// The real file: src/tui/mod.rs declares a test module on lines 67-68 and
/// creates its terminal backend far below them.
#[test]
fn production_source_reads_past_line_68_of_tui_mod() -> Result<(), TestError> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tui/mod.rs");
    let text = std::fs::read_to_string(path)?;
    let prod = production_source(&text);
    assert!(
        prod.lines().count() > 2000,
        "tui/mod.rs production part is {} lines",
        prod.lines().count()
    );
    assert!(
        prod.contains("CrosstermBackend::new("),
        "the backend creation is production code"
    );
    Ok(())
}

/// While the guard lives, a connection to its port never succeeds: nothing
/// listens there. Linux refuses it at once; macOS leaves the SYN unanswered,
/// so there the connect is bounded and must end in a timeout or a refusal.
#[test]
fn a_refused_port_refuses_a_connection() -> Result<(), TestError> {
    let held = ports::refused_tcp_port()?;
    let err = std::net::TcpStream::connect_timeout(&held.addr(), std::time::Duration::from_secs(3))
        .err()
        .ok_or("a connection to the held port must not succeed")?;
    if cfg!(target_os = "linux") {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused,
            "connect to {}: {err}",
            held.addr()
        );
    } else {
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
            ),
            "connect to {}: {err}",
            held.addr()
        );
    }
    Ok(())
}

/// While the guard lives, nothing else can bind its port, so no test running
/// alongside can be handed the number and start listening on it. A helper
/// that reads a port and releases it fails here: that release is the race.
#[test]
fn a_refused_port_cannot_be_taken_while_held() -> Result<(), TestError> {
    let held = ports::refused_tcp_port()?;
    let taken = std::net::TcpListener::bind(held.addr());
    assert_eq!(
        taken.as_ref().err().map(std::io::Error::kind),
        Some(std::io::ErrorKind::AddrInUse),
        "another socket bound the held port {}: {taken:?}",
        held.addr()
    );
    Ok(())
}

/// The guard releases its port when it is dropped, and only then.
#[test]
fn a_refused_port_is_released_when_the_guard_drops() -> Result<(), TestError> {
    let held = ports::refused_tcp_port()?;
    let addr = held.addr();
    drop(held);
    let again = std::net::TcpListener::bind(addr)?;
    assert_eq!(again.local_addr()?, addr);
    Ok(())
}

// ── drain_closed ─────────────────────────────────────────────────────

/// A reader thread that forwards its lines late, then hangs up: the shape of a
/// child's output read back on a loaded host after the child has exited.
fn late_reader(delay: std::time::Duration) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        for line in ["first", "second"] {
            if tx.send(line.to_string()).is_err() {
                return;
            }
        }
    });
    rx
}

/// Lines that reach the channel after a quiet gap are still read, because the
/// drain waits for the reader to hang up rather than for a pause.
///
/// The defect this pays for: four harnesses stopped at the first 200 or 300 ms
/// with no line, so a reader thread that had not yet forwarded the output of a
/// child that had already exited read as no output at all. Under host load the
/// `--relay-holdings` end-to-end tests failed that way with "no stdout".
#[test]
fn drain_closed_reads_lines_that_arrive_after_a_quiet_gap() {
    let rx = late_reader(std::time::Duration::from_millis(800));
    assert_eq!(
        drain_closed(&rx, test_timeout(10)),
        ["first", "second"],
        "the lines that arrived after the quiet gap are read"
    );
}

/// A sender that never hangs up does not hold the drain past its bound.
#[test]
fn drain_closed_returns_by_its_bound_when_the_sender_stays_open() {
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let started = std::time::Instant::now();
    assert!(
        drain_closed(&rx, std::time::Duration::from_millis(400)).is_empty(),
        "a sender that sent nothing yields nothing"
    );
    let took = started.elapsed();
    drop(tx);
    assert!(
        took >= std::time::Duration::from_millis(400) && took < test_timeout(5),
        "returned after {took:?}"
    );
}

/// A sender that has already hung up is read at once: what it sent, and no
/// wait for the bound.
///
/// The bound is a minute, so "not after the bound" is held by a minute and
/// not by the 1 s this test once allowed, which a stalled host could use
/// up: a drain that waited out its bound takes the whole minute.
#[test]
fn drain_closed_returns_at_once_when_the_sender_has_hung_up() {
    let bound = std::time::Duration::from_secs(60);
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send("only".to_string()).unwrap_or_default();
    drop(tx);
    let started = std::time::Instant::now();
    assert_eq!(
        drain_closed(&rx, bound),
        ["only"],
        "what the sender sent before hanging up is read"
    );
    assert!(
        started.elapsed() < bound,
        "a hung-up sender is read at once, not after the bound: {:?}",
        started.elapsed()
    );
}

/// A sender that hung up with nothing sent yields nothing, and the drain
/// does not wait for the bound.
#[test]
fn drain_closed_of_a_sender_that_sent_nothing_returns_empty() {
    let bound = std::time::Duration::from_secs(60);
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    drop(tx);
    let started = std::time::Instant::now();
    assert!(
        drain_closed(&rx, bound).is_empty(),
        "a sender that sent nothing yields nothing"
    );
    assert!(
        started.elapsed() < bound,
        "a hung-up sender is not waited for: {:?}",
        started.elapsed()
    );
}

/// A zero bound reads nothing, even what is queued: the bound is checked
/// before every read.
#[test]
fn drain_closed_with_a_zero_bound_reads_nothing() {
    let (tx, rx) = std::sync::mpsc::channel();
    tx.send("queued".to_string()).unwrap_or_default();
    assert!(
        drain_closed(&rx, std::time::Duration::ZERO).is_empty(),
        "a zero bound has no time to read"
    );
    drop(tx);
}

// ── early reads of a child's piped output ────────────────────────────

/// The marker that lets a test read a child's output as it stands: the read
/// is of a run still going, which [`drain_closed`] would wait out.
const LIVE_MARK: &str = r"//\s*gate:\s*live\s+because\s+\S";

/// What a file that pipes a child's output names. Written in two parts, as
/// are the calls below, so this file's own fixtures are not read as its code.
const PIPED: &str = concat!("Stdio::", "piped()");
/// A non-blocking take of everything queued.
const ITER: &str = concat!(".try_", "iter()");
/// A non-blocking take of one item.
const RECV: &str = concat!(".try_", "recv()");

/// The 1-based lines of `text` that read a channel without waiting, in a file
/// that pipes a child's output (it names `Stdio::piped()`): a `.try_iter()`,
/// or a `while let Ok(..) = ...try_recv()` loop. Each takes only what the
/// reader thread has forwarded so far, so after the child exits it can miss
/// the last lines, which the thread still holds. A line is spared when it or
/// one of the two lines above it carries `// gate: live because <reason>`.
/// A comment line is not a read and is skipped.
///
/// `tests/th_mapping_test.rs` read the end-of-run line that way and failed
/// on main's macOS CI (run 46779088276, 2026-12-01); `tests/hep_test.rs` did
/// the same with its SIGHUP summary. The fix is [`drain_closed`].
fn early_reads(text: &str) -> Result<Vec<usize>, TestError> {
    if !text.contains(PIPED) {
        return Ok(Vec::new());
    }
    let early = regex::Regex::new(r"\.try_iter\(\)|while\s+let\s+Ok\(.*\.try_recv\(\)")?;
    let live = regex::Regex::new(LIVE_MARK)?;
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with("//") || !early.is_match(line) {
            continue;
        }
        let spared = lines[i.saturating_sub(2)..=i]
            .iter()
            .any(|l| live.is_match(l));
        if !spared {
            out.push(i + 1);
        }
    }
    Ok(out)
}

/// A `.try_iter()` after a child's exit, in a file that pipes its output, is
/// found; so is a `try_recv` loop.
#[test]
fn early_reads_finds_a_try_iter_and_a_try_recv_loop() -> Result<(), TestError> {
    let text = format!(
        "let mut c = cmd.stderr({PIPED}).spawn()?;\n\
         c.wait()?;\n\
         let log: Vec<String> = rx{ITER}.collect();\n\
         while let Ok(line) = rx{RECV} {{\n\
         }}\n"
    );
    assert_eq!(early_reads(&text)?, [3, 4], "both early reads");
    Ok(())
}

/// A read marked `gate: live because ...` on its line or the two above is
/// spared; a mark three lines up is not.
#[test]
fn early_reads_spares_a_marked_live_read() -> Result<(), TestError> {
    // Line 4 is spared by its own mark alone (none above it in reach), line 6
    // by the mark on line 5; line 10's mark is three lines up.
    let text = format!(
        "cmd.stdout({PIPED});\n\
         let a = 1;\n\
         let b = 2;\n\
         let more = rx{ITER}.count(); // gate: live because polled\n\
         // gate: live because the run is still going\n\
         let now: Vec<String> = rx{ITER}.collect();\n\
         // gate: live because too far above\n\
         let c = 3;\n\
         let d = 4;\n\
         let late: Vec<String> = rx{ITER}.collect();\n"
    );
    assert_eq!(early_reads(&text)?, [10], "only the unmarked read");
    Ok(())
}

/// A mark without a reason does not spare the read.
#[test]
fn early_reads_needs_a_reason_after_the_mark() -> Result<(), TestError> {
    let text = format!(
        "cmd.stdout({PIPED});\n\
         // gate: live because\n\
         let now: Vec<String> = rx{ITER}.collect();\n"
    );
    assert_eq!(early_reads(&text)?, [3], "a bare mark is not a reason");
    Ok(())
}

/// A file that pipes no child's output is not this rule's concern: its
/// channels are fed by threads it controls.
#[test]
fn early_reads_ignores_a_file_that_pipes_nothing() -> Result<(), TestError> {
    let text = format!("let packets: Vec<Packet> = rx{ITER}.collect();\n");
    assert!(early_reads(&text)?.is_empty(), "no piped child");
    Ok(())
}

/// A blocking read, a `try_recv` checked once for emptiness, and a comment
/// that names the call are not early reads.
#[test]
fn early_reads_ignores_blocking_reads_single_checks_and_comments() -> Result<(), TestError> {
    let text = format!(
        "cmd.stdout({PIPED});\n\
         let all = drain_closed(&rx, bound);\n\
         assert!(rx{RECV}.is_err(), \"nothing sent\");\n\
         let one = rx.recv_timeout(bound);\n\
         /// Not `rx{ITER}`, which would stop early.\n\
         // while let Ok(x) = rx{RECV} {{}}\n"
    );
    assert!(
        early_reads(&text)?.is_empty(),
        "none of these is an early read"
    );
    Ok(())
}

/// No test reads a piped child's output without waiting, unless it says the
/// run is still going: after an exit, every reader is drained until it hangs
/// up, through [`drain_closed`].
#[test]
fn no_test_reads_a_finished_childs_output_early() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = tracked::ls_files(root, &["--", "tests/*.rs"])?;
    assert!(
        files.len() > 100,
        "the listing found the tests: {}",
        files.len()
    );
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(root.join(file))?;
        for line in early_reads(&text)? {
            found.push(format!("{file}:{line}"));
        }
    }
    assert!(
        found.is_empty(),
        "these read a piped child's output without waiting for its reader to \
         hang up; after the child exits use drain_closed (tests/support/drain.rs), \
         or mark a read of a run still going `// gate: live because <reason>`:\n{}",
        found.join("\n")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// `tracked`: the one reader of `git ls-files`. An unmerged path is listed once
// per index stage; the reader returns it once.
// ---------------------------------------------------------------------------

/// A listing without repeats comes back whole, in listing order.
#[test]
fn unique_paths_keeps_a_listing_without_repeats_in_order() {
    assert_eq!(
        tracked::unique_paths(b"docs/b.md\0README.md\0docs/a.md\0"),
        ["docs/b.md", "README.md", "docs/a.md"],
        "no path repeats, so none is removed and none is moved"
    );
}

/// An unmerged path is listed once per stage: three adjacent copies.
#[test]
fn unique_paths_returns_an_unmerged_path_once() {
    assert_eq!(
        tracked::unique_paths(b"README.md\0docs/a.md\0docs/a.md\0docs/a.md\0docs/b.md\0"),
        ["README.md", "docs/a.md", "docs/b.md"],
        "docs/a.md is listed for stages 1, 2 and 3 and is one path"
    );
}

/// Two unmerged pages: the 2026-11-08 count of 350 against a real 346.
#[test]
fn unique_paths_counts_two_unmerged_pages_as_two() {
    let listing = b"a.md\0a.md\0a.md\0b.md\0b.md\0b.md\0c.md\0";
    assert_eq!(
        tracked::unique_paths(listing).len(),
        3,
        "seven listed entries name three paths"
    );
}

/// A path deleted on one side has two stages; a repeat need not be a triple.
#[test]
fn unique_paths_returns_a_path_with_two_stages_once() {
    assert_eq!(
        tracked::unique_paths(b"gone.rs\0gone.rs\0kept.rs\0"),
        ["gone.rs", "kept.rs"],
        "a modify/delete conflict lists the path twice"
    );
}

/// The rule is "each path once", not "collapse neighbors": a listing joined
/// from two calls can repeat a path far from its first copy.
#[test]
fn unique_paths_removes_a_repeat_that_is_not_adjacent() {
    assert_eq!(
        tracked::unique_paths(b"x.rs\0y.rs\0x.rs\0z.rs\0y.rs\0"),
        ["x.rs", "y.rs", "z.rs"],
        "the first position of each path is the one kept"
    );
}

/// The empty listing, and the empty field after the final NUL.
#[test]
fn unique_paths_of_an_empty_listing_is_empty() {
    assert!(tracked::unique_paths(b"").is_empty(), "no bytes, no paths");
    assert!(
        tracked::unique_paths(b"\0\0").is_empty(),
        "empty fields are not paths"
    );
    assert_eq!(
        tracked::unique_paths(b"only.md"),
        ["only.md"],
        "a listing without a final NUL still ends its last path"
    );
}

/// `-z` output carries a path byte for byte: a space or a newline inside a
/// name does not split it, and names that differ only there stay distinct.
#[test]
fn unique_paths_keeps_whitespace_inside_a_name() {
    assert_eq!(
        tracked::unique_paths(b"docs/a b.md\0docs/a\nb.md\0docs/a b.md\0docs/ab.md\0"),
        ["docs/a b.md", "docs/a\nb.md", "docs/ab.md"],
        "only the NUL separates paths"
    );
}

/// Names that differ in case, or by a prefix, are different paths.
#[test]
fn unique_paths_does_not_merge_similar_names() {
    assert_eq!(
        tracked::unique_paths(b"Readme.md\0README.md\0README.md.orig\0docs\0docs/\0"),
        ["Readme.md", "README.md", "README.md.orig", "docs", "docs/"],
        "the comparison is exact"
    );
}

/// A name that is not UTF-8 is still one path, listed once.
#[test]
fn unique_paths_returns_a_non_utf8_name_once() {
    let listed = tracked::unique_paths(b"caf\xe9.md\0caf\xe9.md\0caf\xe9.md\0");
    assert_eq!(
        listed.len(),
        1,
        "three stages of one path, whatever its bytes: {listed:?}"
    );
}

/// A `git` for a repository the test builds, with every variable a hook
/// exports removed, so the child discovers `dir` and not the repository being
/// committed to.
fn fixture_git(dir: &std::path::Path) -> std::process::Command {
    let mut git = std::process::Command::new("git");
    git.current_dir(dir);
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_") {
            git.env_remove(name);
        }
    }
    git
}

/// Runs `git <args>` in the fixture with `input` on stdin; returns stdout.
fn fixture_run(dir: &std::path::Path, args: &[&str], input: &str) -> Result<String, TestError> {
    use std::io::Write as _;
    let mut child = fixture_git(dir)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("the child has no stdin")?
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// A repository whose index holds `conflict.md` at stages 1, 2 and 3 and
/// `clean.md` at stage 0: the index a conflicted merge leaves, written
/// directly, with no commit and no merge.
fn repository_with_an_unmerged_path() -> Result<tempfile::TempDir, TestError> {
    let dir = tempfile::tempdir()?;
    fixture_run(dir.path(), &["init", "-q"], "")?;
    let mut entries = String::new();
    for (stage, body) in [(1, "base\n"), (2, "ours\n"), (3, "theirs\n")] {
        let blob = fixture_run(dir.path(), &["hash-object", "-w", "--stdin"], body)?;
        entries.push_str(&format!("100644 {blob} {stage}\tconflict.md\n"));
    }
    let blob = fixture_run(dir.path(), &["hash-object", "-w", "--stdin"], "clean\n")?;
    entries.push_str(&format!("100644 {blob} 0\tclean.md\n"));
    fixture_run(dir.path(), &["update-index", "--index-info"], &entries)?;
    Ok(dir)
}

/// The fixture is the real condition: git itself lists the unmerged path
/// three times. Without this the next test could pass over a clean index.
#[test]
fn git_lists_an_unmerged_path_once_per_stage() -> Result<(), TestError> {
    let dir = repository_with_an_unmerged_path()?;
    let raw = fixture_run(dir.path(), &[concat!("ls-", "files")], "")?;
    assert_eq!(
        raw.lines().filter(|path| *path == "conflict.md").count(),
        3,
        "git lists one entry per stage: {raw:?}"
    );
    Ok(())
}

/// The reader, over that index, returns each path once.
#[test]
fn ls_files_returns_an_unmerged_path_once() -> Result<(), TestError> {
    let dir = repository_with_an_unmerged_path()?;
    let listed = tracked::ls_files_from(fixture_git(dir.path()), &[])?;
    assert_eq!(
        listed,
        ["clean.md", "conflict.md"],
        "conflict.md has three stages and is one tracked path"
    );
    Ok(())
}

/// A pathspec narrows the listing, and the unmerged path is still one path.
#[test]
fn ls_files_with_a_pathspec_returns_an_unmerged_path_once() -> Result<(), TestError> {
    let dir = repository_with_an_unmerged_path()?;
    let listed = tracked::ls_files_from(fixture_git(dir.path()), &["--", "conf*"])?;
    assert_eq!(
        listed,
        ["conflict.md"],
        "the pathspec selects the unmerged path alone"
    );
    Ok(())
}

/// A pathspec that matches nothing is an empty listing, not an error.
#[test]
fn ls_files_with_a_pathspec_that_matches_nothing_is_empty() -> Result<(), TestError> {
    let dir = repository_with_an_unmerged_path()?;
    let listed = tracked::ls_files_from(fixture_git(dir.path()), &["--", "*.rs"])?;
    assert!(listed.is_empty(), "no Rust file is tracked: {listed:?}");
    Ok(())
}

/// Outside a repository git fails, and the reader says so: an empty listing
/// there would let every gate that scans it pass over nothing.
#[test]
fn ls_files_outside_a_repository_is_an_error() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let mut git = fixture_git(dir.path());
    git.env("GIT_CEILING_DIRECTORIES", dir.path());
    let result = tracked::ls_files_from(git, &[]);
    let message = match result {
        Ok(listed) => return Err(format!("listed {listed:?} outside a repository").into()),
        Err(e) => e.to_string(),
    };
    assert!(
        message.contains("git ls-files") && message.contains("failed"),
        "the error names the command that failed: {message}"
    );
    Ok(())
}

/// An option git does not know is an error, with git's own message in it.
#[test]
fn ls_files_with_an_unknown_option_is_an_error() -> Result<(), TestError> {
    let dir = repository_with_an_unmerged_path()?;
    let result = tracked::ls_files_from(fixture_git(dir.path()), &["--no-such-option"]);
    let message = match result {
        Ok(listed) => return Err(format!("listed {listed:?} for an unknown option").into()),
        Err(e) => e.to_string(),
    };
    assert!(
        message.contains("no-such-option"),
        "the error carries the arguments: {message}"
    );
    Ok(())
}

/// The real repository lists something, and nothing twice.
#[test]
fn ls_files_over_this_repository_lists_no_path_twice() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(root, &[])?;
    let distinct: std::collections::BTreeSet<&String> = listed.iter().collect();
    assert!(
        listed.iter().any(|path| path == "Cargo.toml"),
        "the listing is of this repository"
    );
    assert_eq!(
        listed.len(),
        distinct.len(),
        "a path is listed more than once"
    );
    Ok(())
}

/// The scan that finds a direct call: what it reports and what it exempts.
#[test]
fn raw_listing_lines_reports_a_direct_call_and_exempts_stage_free_questions() {
    let call = concat!("\"ls-", "files\"");
    let src = format!(
        "let a = git.args([{call}, \"-z\"]);\n\
         let b = git.args([{call}, \"--error-unmatch\", rel]);\n\
         let c = git.args([{call}, \"--others\", \"--exclude-standard\"]);\n\
         let d = git.args([{call}, \"-s\", \"-z\"]);\n\
         let e = git.args([{call}, \"-o\"]);\n\
         // prose that says git ls-files is not a call\n\
         let f = git.args([{call}]);\n\
         let g = git.args([\n\
             {call},\n\
             \"--error-unmatch\",\n\
         ]);\n\
         let h = git.args([\n\
             {call},\n\
             \"-z\",\n\
             \"--others\",\n\
         ]);\n"
    );
    assert_eq!(
        tracked::raw_listing_lines(&src),
        [1, 7, 13],
        "lines 2 to 5 and 9 ask a question a repeated path cannot change; line 6 has no call; \
         the call on line 13 has its flag two lines down, outside the window"
    );
    assert!(
        tracked::raw_listing_lines("").is_empty(),
        "an empty file has no call"
    );
}

/// Direct calls that stay, each with the reason a repeat cannot reach it.
const RAW_LISTING_ALLOWED: &[(&str, &str, &str)] = &[
    (
        "tests/support/tracked.rs",
        ".args([",
        "the shared reader itself",
    ),
    (
        "scripts/lib_tracked.py",
        "\"-z\", *args]",
        "the shared reader for the scripts",
    ),
    (
        "tests/staged_inputs_gate_test.rs",
        "!builds_its_own_repository(",
        "source text handed to a predicate, never run",
    ),
    (
        "scripts/tests/test_lib_tracked.py",
        "raw = _git(repo,",
        "counts the repeats on purpose: proves the fixture index is unmerged",
    ),
    (
        "scripts/tests/test_check_rustfmt_list.py",
        ".splitlines().count(",
        "counts the repeats on purpose: proves the fixture index is unmerged",
    ),
];

/// **The rule over the tree.** No test and no script lists tracked files with
/// a `git ls-files` call of its own. Each one that did read an unmerged path
/// once per stage; one reader per language removes the repeats in one place.
#[test]
fn no_test_or_script_lists_tracked_files_without_the_shared_reader() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = tracked::ls_files(root, &["--", "tests", "scripts", ".githooks"])?;
    let mut scanned = 0usize;
    let mut direct = Vec::new();
    for rel in files
        .iter()
        .filter(|rel| rel.ends_with(".rs") || rel.ends_with(".py"))
    {
        let Ok(src) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        scanned += 1;
        let lines: Vec<&str> = src.lines().collect();
        for number in tracked::raw_listing_lines(&src) {
            let line = lines.get(number - 1).copied().unwrap_or_default();
            let allowed = RAW_LISTING_ALLOWED
                .iter()
                .any(|(file, part, _)| file == rel && line.contains(part));
            if !allowed {
                direct.push(format!("{rel}:{number}: {}", line.trim()));
            }
        }
    }
    assert!(
        scanned > 300,
        "the scan read {scanned} files; the tree has more than 300 Rust tests and Python scripts"
    );
    assert!(
        direct.is_empty(),
        "{} direct `git ls-files` call(s). An unmerged path is listed once per stage; use \
         `tracked::ls_files` (tests/support/tracked.rs) or `lib_tracked.ls_files` \
         (scripts/lib_tracked.py), which return each path once:\n{}",
        direct.len(),
        direct.join("\n")
    );
    Ok(())
}

/// Every allowed direct call still exists: an entry for a line that is gone
/// would exempt whatever is written there next.
#[test]
fn every_allowed_direct_listing_call_still_exists() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, part, reason) in RAW_LISTING_ALLOWED {
        let src = std::fs::read_to_string(root.join(file))?;
        let lines: Vec<&str> = src.lines().collect();
        let found = tracked::raw_listing_lines(&src)
            .into_iter()
            .filter_map(|number| lines.get(number - 1))
            .any(|line| line.contains(part));
        assert!(
            found,
            "{file} no longer has a direct call on a line containing {part:?} ({reason}); \
             remove the entry"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// tool_counts: every stated count of the MCP tool surface, in any text.
//
// docs/mcp-deploy.md said "all ten bundles, 76 tools" for a month while 80
// were registered: the count gate read four named files and three phrasings.
// These drive the finder with text and a registry of the test's own, so each
// rule is held without the repository's docs.
// ---------------------------------------------------------------------------

/// The surface the claim tests compare against.
const SURFACE: tool_counts::Surface = tool_counts::Surface {
    total: 80,
    read_only: 67,
    write: 13,
};

/// A registry of the test's own for the "Tools listed" table tests.
const BUNDLES: &[(&str, &[&str])] = &[("core", &["a", "b"]), ("vcon", &["c"])];

/// The (kind, value, line) of each claim, for compact assertions.
fn claim_summary(text: &str) -> Result<Vec<(tool_counts::Kind, usize, usize)>, TestError> {
    Ok(tool_counts::claims(text)?
        .into_iter()
        .map(|c| (c.kind, c.value, c.line))
        .collect())
}

/// Digits and the number words the docs use are read as counts.
#[test]
fn tool_counts_number_value_reads_digits_and_words() {
    for (word, value) in [
        ("80", 80),
        ("thirteen", 13),
        ("Sixty-seven", 67),
        ("twenty", 20),
        ("Eighty", 80),
    ] {
        assert_eq!(
            tool_counts::number_value(word),
            Some(value),
            "{word:?} must read as {value}"
        );
    }
}

/// Words that are not a number are not a count.
#[test]
fn tool_counts_number_value_refuses_what_is_not_a_number() {
    for word in [
        "",
        "eightyish",
        "sixty-ten",
        "ten-six",
        "1e3",
        "-5",
        "fifty-odd",
    ] {
        assert_eq!(
            tool_counts::number_value(word),
            None,
            "{word:?} is not a count"
        );
    }
}

/// The ends of the range: zero, ninety-nine, leading zeros, and digits too
/// long for a usize.
#[test]
fn tool_counts_number_value_edges() {
    assert_eq!(tool_counts::number_value("0"), Some(0), "zero is a count");
    assert_eq!(
        tool_counts::number_value("ninety-nine"),
        Some(99),
        "the largest word count"
    );
    assert_eq!(
        tool_counts::number_value("080"),
        Some(80),
        "leading zeros are still digits"
    );
    assert_eq!(
        tool_counts::number_value("99999999999999999999999"),
        None,
        "a number past usize is no count"
    );
}

/// The phrasings of a total that the docs have used are each found.
#[test]
fn tool_counts_finds_each_total_phrasing() -> Result<(), TestError> {
    use tool_counts::Kind::Total;
    for (text, value) in [
        ("The server offers 80 tools. Every tool costs", 80),
        ("sipnab registers 80 MCP tools. That is more", 80),
        ("about 35 Model Context Protocol tools here", 35),
        ("By default the server loads all ten bundles, 76 tools.", 76),
        ("the full build answered `sipnab` and listed 80 tools,", 80),
        ("- **MCP server.** 80 tools over stdio or HTTP.", 80),
        ("lists eighty tools", 80),
    ] {
        assert_eq!(
            claim_summary(text)?,
            vec![(Total, value, 1)],
            "{text:?} states a total of {value}"
        );
    }
    Ok(())
}

/// The split into read-only and write tools is found in each phrasing the
/// docs have used.
#[test]
fn tool_counts_finds_each_split_phrasing() -> Result<(), TestError> {
    use tool_counts::Kind::{ReadOnly, Total, Write};
    for (text, want) in [
        ("  - 66 only read.", vec![(ReadOnly, 66, 1)]),
        (
            "80 tools cover x. 67 are read-only.",
            vec![(Total, 80, 1), (ReadOnly, 67, 1)],
        ),
        (
            "Sixty-seven are `readOnlyHint: true`.",
            vec![(ReadOnly, 67, 1)],
        ),
        (
            "Sixty-seven of the 80 tools are `readOnlyHint: true`. These thirteen are not.",
            vec![(ReadOnly, 67, 1), (Total, 80, 1), (Write, 13, 1)],
        ),
        (
            "  - The 13 that write each say what they change.",
            vec![(Write, 13, 1)],
        ),
        ("Thirteen write a file or act on the", vec![(Write, 13, 1)]),
        ("Of the thirteen that write files", vec![(Write, 13, 1)]),
    ] {
        assert_eq!(claim_summary(text)?, want, "{text:?}");
    }
    Ok(())
}

/// A claim wrapped across lines is still found, on the line of its number.
#[test]
fn tool_counts_finds_a_claim_wrapped_across_lines() -> Result<(), TestError> {
    use tool_counts::Kind::{Total, Write};
    assert_eq!(
        claim_summary("one\ntwo\nsipnab registers 80\nMCP tools.")?,
        vec![(Total, 80, 3)],
        "the number is on line 3 and `tools` on line 4"
    );
    assert_eq!(
        claim_summary("x names the thirteen that\n  are not.")?,
        vec![(Write, 13, 1)],
        "a write count wrapped before `are not`"
    );
    Ok(())
}

/// Counts of other things, a version number and a subset below the floor of
/// any total are not claims about the surface.
#[test]
fn tool_counts_ignores_what_is_not_a_surface_count() -> Result<(), TestError> {
    for text in [
        "before 0.5.130 the MCP lint tools honored a",
        "It installs the two tools.",
        "Its tool table listed 7 of the 11 registered tools.",
        "All 8 additional tools registered",
        "tools 80",
        "80 toolsets",
        "80 a b c d tools",
        "it mirrored 7 of a call's 13 messages",
        "Thirteen are synthetic",
        "Most tools only read what sipnab holds.",
        "sipnab sends rtpengine three of its commands, and no others. All three only\nread:",
        "19 are read-only",
    ] {
        assert_eq!(claim_summary(text)?, vec![], "{text:?} is no surface count");
    }
    Ok(())
}

/// Edges: empty text, a claim at offset 0, a number in emphasis, and
/// several claims numbered by line.
#[test]
fn tool_counts_claim_edges() -> Result<(), TestError> {
    use tool_counts::Kind::{ReadOnly, Total};
    assert_eq!(claim_summary("")?, vec![], "empty text has no claim");
    assert_eq!(
        claim_summary("20 tools; 20 only read; 2 that write")?,
        vec![
            (tool_counts::Kind::Total, 20, 1),
            (ReadOnly, 20, 1),
            (tool_counts::Kind::Write, 2, 1)
        ],
        "the floor is inclusive, and a write count has none"
    );
    assert_eq!(
        claim_summary("80 tools, café; 67 only read")?,
        vec![(Total, 80, 1), (ReadOnly, 67, 1)],
        "text that is not ASCII is read past"
    );
    assert_eq!(claim_summary("80 tools")?, vec![(Total, 80, 1)], "offset 0");
    assert_eq!(
        claim_summary("the **80** tools")?,
        vec![(Total, 80, 1)],
        "a number in bold is still stated"
    );
    assert_eq!(
        claim_summary("80 tools\n\n66 only read\n")?,
        vec![(Total, 80, 1), (ReadOnly, 66, 3)],
        "each claim carries its own line"
    );
    let claims = tool_counts::claims("x 76 tools.")?;
    assert!(
        claims.first().is_some_and(|c| c.text.contains("76 tools")),
        "the matched words go into the failure message: {claims:?}"
    );
    Ok(())
}

/// Text that states the registry's counts has nothing wrong.
#[test]
fn tool_counts_accepts_counts_that_match() -> Result<(), TestError> {
    let text = "80 MCP tools.\n- 67 only read.\n- The 13 that write.\nSixty-seven of the \
                80 tools are `readOnlyHint: true`. These thirteen are not.";
    assert_eq!(
        tool_counts::wrong_claims(text, SURFACE, &[])?,
        vec![],
        "every count matches"
    );
    Ok(())
}

/// Each kind of count is held to its own number.
#[test]
fn tool_counts_reports_each_wrong_kind() -> Result<(), TestError> {
    use tool_counts::Kind::{ReadOnly, Total, Write};
    for (text, kind, value) in [
        (
            "By default the server loads all ten bundles, 76 tools.",
            Total,
            76,
        ),
        ("  - 66 only read.", ReadOnly, 66),
        ("  - The 12 that write each say", Write, 12),
        ("Sixty-six are `readOnlyHint: true`.", ReadOnly, 66),
    ] {
        let wrong = tool_counts::wrong_claims(text, SURFACE, &[])?;
        assert_eq!(
            wrong.iter().map(|c| (c.kind, c.value)).collect::<Vec<_>>(),
            vec![(kind, value)],
            "{text:?} must be reported"
        );
    }
    Ok(())
}

/// An excused phrase covers the claim inside it and nothing else.
#[test]
fn tool_counts_excuses_only_the_claim_inside_the_phrase() -> Result<(), TestError> {
    let past = "There were 24 MCP tools when this analysis was written";
    assert_eq!(
        tool_counts::wrong_claims(past, SURFACE, &[])?,
        tool_counts::claims(past)?,
        "without the excuse the historical count is wrong"
    );
    assert_eq!(
        tool_counts::wrong_claims(past, SURFACE, &[past])?,
        vec![],
        "the excuse covers it"
    );
    let both = format!("{past}. Now 76 tools.");
    assert_eq!(
        tool_counts::wrong_claims(&both, SURFACE, &[past])?
            .iter()
            .map(|c| c.value)
            .collect::<Vec<_>>(),
        vec![76],
        "the excuse must not cover a claim outside it"
    );
    Ok(())
}

/// A table of `--mcp-tools` selections that states what the bundles load
/// has no wrong row.
#[test]
fn tool_counts_listed_table_that_matches() {
    let text = "| `--mcp-tools` | Tools listed |\n|---|---|\n| not given | 3 |\n\
                | `core` | 2 |\n| `core,vcon` | 3 |\n";
    assert_eq!(
        tool_counts::wrong_listed_rows(text, BUNDLES),
        (1, vec![]),
        "one table, every row right"
    );
}

/// A stale total, a stale bundle row and a selection naming nothing are
/// each reported with what the bundles give.
#[test]
fn tool_counts_listed_table_reports_wrong_rows() {
    let text = "intro\n| `--mcp-tools` | Tools listed |\n|---|---|\n| not given | 76 |\n\
                | `core` | 9 |\n| `nosuch` | 1 |\n";
    let (tables, wrong) = tool_counts::wrong_listed_rows(text, BUNDLES);
    assert_eq!(tables, 1, "one table");
    let got: Vec<_> = wrong
        .iter()
        .map(|r| (r.line, r.selection.as_str(), r.stated, r.expected))
        .collect();
    assert_eq!(
        got,
        vec![
            (4, "not given", 76, Some(3)),
            (5, "`core`", 9, Some(2)),
            (6, "`nosuch`", 1, None),
        ],
        "each wrong row with its line and the bundles' number"
    );
}

/// Edges: no table, a table that ends at a blank line, `full`, a single tool
/// name, a repeated bundle, spaces in the list and two tables.
#[test]
fn tool_counts_listed_table_edges() {
    assert_eq!(
        tool_counts::wrong_listed_rows("no table here\n| a | 1 |\n", BUNDLES),
        (0, vec![]),
        "a table without the header is not read"
    );
    let ended = "| `--mcp-tools` | Tools listed |\n|---|---|\n| `core` | 2 |\n\n| `core` | 9 |\n";
    assert_eq!(
        tool_counts::wrong_listed_rows(ended, BUNDLES),
        (1, vec![]),
        "a row after the blank line belongs to another table"
    );
    let shapes = "| `--mcp-tools` | Tools listed |\n|---|---|\n| `full` | 3 |\n| `a` | 1 |\n\
                  | `core,core` | 2 |\n| `core, vcon` | 3 |\n| `a,core` | 2 |\n\n\
                  | `--mcp-tools` | Tools listed |\n|---|---|\n| `vcon` | 1 |\n";
    assert_eq!(
        tool_counts::wrong_listed_rows(shapes, BUNDLES),
        (2, vec![]),
        "full, a tool, a repeat, spaces, an overlap; two tables"
    );
}
