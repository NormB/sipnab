// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A reader that goes away must not turn a finished run into a crash.
//!
//! `sipnab ... 2>&1 | head -1` closes the pipe that carries both stdout and
//! stderr after one line. Every later write fails with `EPIPE`. stdout already
//! treats that as the reader's choice; stderr did not: `eprintln!` panics when
//! its write fails, and so does the `eprintln!` tracing-subscriber uses to
//! report a log line it could not write. The panic hook then exited 101 and
//! wrote a crash report for a run that had done everything it was asked.
//!
//! Each test hands the child a pipe whose read end is already closed, so every
//! write to it fails from the first byte. Racing a real `head` would make the
//! failure depend on timing; this makes it depend only on sipnab.

#[path = "support/tracked.rs"]
mod tracked;

use std::process::{Command, Stdio};

/// The error a test returns: any error, boxed, so `?` works on I/O,
/// parse and JSON errors alike.
type TestError = Box<dyn std::error::Error>;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// A pipe nobody will ever read: the read end is dropped before the child
/// starts, so the child's writes to it fail with `EPIPE`.
fn reader_gone() -> Result<Stdio, TestError> {
    let (reader, writer) = std::io::pipe()?;
    drop(reader);
    Ok(Stdio::from(writer))
}

/// Run sipnab with `args`, stderr into a pipe with no reader, and return the
/// exit code. Crash reports go to a private directory, so a panic is visible
/// to the test as a file and never lands in the developer's own state
/// directory.
fn exit_code_with_stderr_gone(
    args: &[&str],
    log: &str,
    stdout: Stdio,
) -> Result<(i32, usize), TestError> {
    let state = tempfile::tempdir()?;
    let status = Command::new(env!("CARGO_BIN_EXE_sipnab"))
        .args(args)
        .env("SIPNAB_LOG", log)
        .env("XDG_STATE_HOME", state.path())
        .env("HOME", state.path())
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(reader_gone()?)
        .status()?;
    let reports = walk_count(state.path());
    Ok((status.code().unwrap_or(-1), reports))
}

/// Number of files under `dir`, recursively.
fn walk_count(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .map(|e| {
                    let p = e.path();
                    if p.is_dir() { walk_count(&p) } else { 1 }
                })
                .sum()
        })
        .unwrap_or(0)
}

/// The log lines a batch run writes to stderr must not crash it when nobody
/// reads stderr. This is the `tracing` path: the subscriber's own report of
/// the failed write was itself an `eprintln!`.
#[test]
fn log_lines_to_a_closed_stderr_do_not_crash_a_batch_run() -> Result<(), TestError> {
    let pcap = fixture("sip_call.pcap");
    let (code, reports) = exit_code_with_stderr_gone(&["-N", "-I", &pcap], "info", Stdio::null())?;
    assert_eq!(code, 0, "exit {code}; 101 is the panic hook");
    assert_eq!(reports, 0, "a crash report was written");
    Ok(())
}

/// sipnab's own `eprintln!` lines, with logging off so only they write to
/// stderr: a capture with RTP and no SIP prints its guidance that way.
#[test]
fn guidance_lines_to_a_closed_stderr_do_not_crash_a_batch_run() -> Result<(), TestError> {
    let pcap = fixture("turn_relay.pcap");
    let (code, reports) = exit_code_with_stderr_gone(&["-N", "-I", &pcap], "off", Stdio::null())?;
    assert_eq!(code, 0, "exit {code}; 101 is the panic hook");
    assert_eq!(reports, 0, "a crash report was written");
    Ok(())
}

/// `2>&1 | head`: stdout and stderr both lose their reader. stdout's
/// `BrokenPipe` already counted as success; stderr's must not undo that.
#[test]
fn both_streams_closed_is_a_clean_exit() -> Result<(), TestError> {
    let pcap = fixture("sip_call.pcap");
    let (code, reports) = exit_code_with_stderr_gone(&["-N", "-I", &pcap], "info", reader_gone()?)?;
    assert_eq!(code, 0, "exit {code}; 101 is the panic hook");
    assert_eq!(reports, 0, "a crash report was written");
    Ok(())
}

/// No source file writes to stderr with `eprintln!` or `eprint!`, which panic
/// when the write fails. `stderr_line!` (defined in `src/lib.rs`) writes the
/// same line and drops the error. One rule in one place: a new `eprintln!`
/// anywhere in `src/` would bring the crash back on its own path.
#[test]
fn no_source_file_uses_a_panicking_stderr_macro() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(
        root,
        &[
            "--",
            "src/*.rs",
            "src/**/*.rs",
            "crates/sipnab-common/src/*.rs",
        ],
    )?;
    let mut files = 0;
    let mut offenders = Vec::new();
    for rel in listed.iter().map(String::as_str) {
        if rel.is_empty() {
            continue;
        }
        files += 1;
        let text = std::fs::read_to_string(root.join(rel))?;
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("eprintln!") || code.contains("eprint!") {
                offenders.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    assert!(files >= 290, "read only {files} source files");
    assert!(
        offenders.is_empty(),
        "{} stderr write(s) that panic when stderr is a closed pipe; use \
         stderr_line!: {offenders:?}",
        offenders.len()
    );
    Ok(())
}

// ── Every line on stderr is written as one event ────────────────────────
//
// A fail2ban jail can read sipnab's standard error, and a line there can
// quote a name or a header from the network. `stderr_line!` and the log
// writer put captured text where no filter takes it for an event
// (`sipnab::text::one_log_event`); a line written straight to the handle does
// not. So each use of the handle in `src/` is counted here, with its reason.

/// The files that use the stderr handle, how often, and why each may.
const STDERR_HANDLES: &[(&str, usize, &str)] = &[
    (
        "src/lib.rs",
        1,
        "the macro `stderr_line!`, which writes one event",
    ),
    (
        "src/output/cli_print.rs",
        3,
        "a terminal check, and the log writer, which writes one event",
    ),
    (
        "src/crash.rs",
        2,
        "the panic message as one event, and the image list and backtrace, \
         which hold no captured text",
    ),
    (
        "src/security/alerting.rs",
        1,
        "`--alert-json`: one JSON object a line, its values defused before",
    ),
    (
        "src/security/hook_env.rs",
        1,
        "handed to a hook as its standard output, where MCP owns sipnab's own",
    ),
    (
        "src/app/bootstrap.rs",
        8,
        "fixed refusals of a flag this build lacks, and the result line of a \
         command that ends before any capture",
    ),
    (
        "src/app/queries/b3.rs",
        1,
        "a fixed refusal of a flag this build lacks",
    ),
    (
        "src/app/recording_law.rs",
        1,
        "a fixed notice, which must know whether the write succeeded",
    ),
    ("src/app/cert.rs", 1, "`sipnab cert` captures nothing"),
    ("src/app/fleet.rs", 4, "`sipnab fleet` captures nothing"),
    (
        "src/app/fleet_query.rs",
        4,
        "`sipnab fleet` captures nothing",
    ),
    (
        "src/app/g729_install.rs",
        3,
        "`sipnab g729` captures nothing",
    ),
    (
        "src/main.rs",
        6,
        "fixed texts of the binary, which cannot use the macro, and a \
         terminal check",
    ),
    ("src/privilege.rs", 1, "a test's own notice"),
    ("src/test_prereq.rs", 1, "a test's own notice"),
];

/// How often `text` takes the process's stderr: a call of `stderr()` that is
/// no method (`child.stderr()` is one), or the name of its descriptor.
fn stderr_handles(text: &str) -> usize {
    let tokens = code_tokens(text);
    (0..tokens.len())
        .filter(|&i| {
            let method = i > 0 && tokens_are(&tokens, i - 1, &["."]);
            tokens_are(&tokens, i, &["STDERR_FILENO"])
                || (tokens_are(&tokens, i, &["stderr", "(", ")"]) && !method)
        })
        .count()
}

/// The files under `src/` in which `count` finds something, and how much.
fn uses_in_src(count: fn(&str) -> usize) -> Result<Vec<(String, usize)>, TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(root, &["--", "src/*.rs", "src/**/*.rs"])?;
    let mut found = Vec::new();
    for rel in listed.into_iter().filter(|rel| !rel.is_empty()) {
        let uses = count(&std::fs::read_to_string(root.join(&rel))?);
        if uses > 0 {
            found.push((rel, uses));
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// The files and counts of a table of named uses, as [`uses_in_src`] has them.
fn named_uses(table: &[(&str, usize, &str)]) -> Vec<(String, usize)> {
    let mut named: Vec<_> = table.iter().map(|&(f, n, _)| (f.to_owned(), n)).collect();
    named.sort_unstable();
    named
}

/// A new writer to stderr goes through `stderr_line!`, or is named above.
#[test]
fn every_use_of_the_stderr_handle_is_named() -> Result<(), TestError> {
    assert_eq!(
        uses_in_src(stderr_handles)?,
        named_uses(STDERR_HANDLES),
        "write the line with stderr_line!, or name the file and its reason"
    );
    Ok(())
}

/// The files that clean a text with `terminal_block` alone, how often, and
/// why. A jail can read standard output too, and a table begins its rows with
/// captured text, so every other text answer goes through `answer_text`.
const TEXT_WITH_BAN_MARKS: &[(&str, usize, &str)] = &[
    ("src/lib.rs", 1, "`stderr_line!`: `one_log_event` follows"),
    (
        "src/crash.rs",
        1,
        "the panic message: `one_log_event` follows",
    ),
    (
        "src/output/cli_print.rs",
        1,
        "the messages of `-N`, printed as they came",
    ),
    (
        "src/output/call_report.rs",
        1,
        "also the answer of an MCP call; `--call-report` prints it with \
         `emit_text`",
    ),
    (
        "src/app/batch.rs",
        3,
        "`--text-dump`, whose messages are printed as they came, and \
         `--recommend-block`, whose filter has to say `src=`",
    ),
];

/// How often `text` calls `terminal_block`.
fn terminal_blocks(text: &str) -> usize {
    let tokens = code_tokens(text);
    (0..tokens.len())
        .filter(|&i| tokens_are(&tokens, i, &["terminal_block", "("]))
        .count()
}

/// A new text answer goes through `answer_text`, or is named above.
#[test]
fn every_text_that_keeps_its_ban_marks_is_named() -> Result<(), TestError> {
    let mut found = uses_in_src(terminal_blocks)?;
    // Where the function lives, beside `answer_text` and its tests.
    found.retain(|(file, _)| file != "src/text.rs");
    assert_eq!(
        found,
        named_uses(TEXT_WITH_BAN_MARKS),
        "clean the text with answer_text, or name the file and its reason"
    );
    Ok(())
}

/// The files that write to standard output without `emit_text`, how often, and
/// why the text needs no `answer_text` there, or where it gets it. `emit_text`
/// cleans what it prints, so it is not counted.
const STDOUT_WRITERS: &[(&str, usize, &str)] = &[
    (
        "src/app/batch.rs",
        21,
        "`write_stdout` and `write_text` themselves; JSON; digests of vCons; \
         filters for Wireshark, which break the marks on their own; \
         `--recommend-block`; tables and `--lint` lines cleaned by the caller",
    ),
    (
        "src/app/bootstrap.rs",
        23,
        "JSON of a relay; what the operator set or asked for: configuration, \
         completions, YANG module, token, spool, named probes; a frame as a \
         hexdump, whose lines hold too little of it for a mark and an address; \
         a found probe and an unread container cleaned by the caller; a test",
    ),
    ("src/app/cert.rs", 1, "the operator's own certificate"),
    (
        "src/app/fleet.rs",
        3,
        "keys and manifests of the operator; the table cleaned before it",
    ),
    ("src/app/fleet_query.rs", 1, "the table cleaned before it"),
    ("src/app/g729_install.rs", 2, "sipnab's own table file"),
    ("src/app/journal_cli.rs", 2, "each line cleaned before it"),
    (
        "src/app/queries/mod.rs",
        1,
        "JSON, or an answer cleaned before it",
    ),
    ("src/crash.rs", 1, "escape codes that restore the terminal"),
    ("src/mcp/transport.rs", 1, "the JSON-RPC wire"),
    (
        "src/output/cli_print.rs",
        2,
        "the messages of `-N`, printed as they came; a terminal check",
    ),
    (
        "src/output/sink.rs",
        1,
        "the messages and JSON lines of a batch run",
    ),
    ("src/output/stdout.rs", 7, "where the writers live"),
    (
        "src/process_isolation/worker_process.rs",
        2,
        "the wire between a worker and its parent",
    ),
    ("src/security/evidence.rs", 1, "JSON lines"),
    ("src/tui/clipboard.rs", 1, "the TUI's terminal"),
    ("src/tui/mod.rs", 7, "the TUI's terminal"),
    ("src/tui/terminal_input.rs", 4, "the TUI's terminal"),
];

/// How often `text` writes to standard output on a way that cleans nothing:
/// `out!`, `outln!`, `write_stdout`, the checked handle, or a call of
/// `stdout()` that is no method (`child.stdout()` is one).
fn stdout_writers(text: &str) -> usize {
    let tokens = code_tokens(text);
    (0..tokens.len())
        .filter(|&i| {
            let is = |parts: &[&str]| tokens_are(&tokens, i, parts);
            let method = i > 0 && tokens_are(&tokens, i - 1, &["."]);
            is(&["out", "!", "("])
                || is(&["outln", "!", "("])
                || is(&["write_stdout"])
                || is(&["stdout", "::", "lock"])
                || is(&["stdout", "::", "handle"])
                || is(&["stdout", "::", "emit"])
                || (is(&["stdout", "(", ")"]) && !method)
        })
        .count()
}

/// A new writer to standard output goes through `emit_text`, or is named above.
#[test]
fn every_writer_to_stdout_that_cleans_nothing_is_named() -> Result<(), TestError> {
    assert_eq!(
        uses_in_src(stdout_writers)?,
        named_uses(STDOUT_WRITERS),
        "print the text with emit_text, or name the file and its reason"
    );
    Ok(())
}

/// The count sees each way to standard output and no other name.
#[test]
fn the_stdout_count_reads_code_only() {
    let source = r#"
        // outln!("a comment")
        outln!("outln!()");
        out!("{x}");
        if out != other {}
        render(&value, write_stdout);
        let mut lock = crate::output::stdout::lock();
        let _ = writeln!(std::io::stdout(), "std::io::stdout()");
        crate::output::stdout::emit_text(&report);
        let pipe = child.stdout();
        command.stdout(Stdio::null());
    "#;
    assert_eq!(
        stdout_writers(source),
        5,
        "two macros, one function, one lock and one handle"
    );
}

/// The count sees each way to the handle and no other name.
#[test]
fn the_stderr_count_reads_code_only() {
    let source = r#"
        // std::io::stderr()
        let _ = writeln!(std::io::stderr(), "std::io::stderr()");
        let mut err = stderr();
        dup2(fd, libc::STDERR_FILENO);
        let pipe = child.stderr();
        command.stderr(Stdio::null());
    "#;
    assert_eq!(stderr_handles(source), 3, "two calls and one descriptor");
}

// ── Every tracing fmt builder drops the lines it cannot write ───────────
//
// tracing-subscriber's `fmt()` builder (0.3.23) sets `log_internal_errors`
// to true. Then a log line that cannot be written is reported with
// `eprintln!` to the same stderr, which panics when that write fails too.
// The run's own subscriber set it to false; the scanner-kill worker's did
// not, and a worker whose stderr lost its reader exited 101 at its next log
// line (WORKER-TRACING-PANICS-ON-CLOSED-STDERR). `eprintln!` is banned in
// `src/` above, but this one is inside the dependency, so the rule is on the
// builder: every tracing fmt builder in `src/` calls
// `.log_internal_errors(false)` in its own chain. The stderr subscribers go
// through one function, `output::cli_print::stderr_log_subscriber`.

/// How a tracing fmt builder breaks the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Breach {
    /// A builder whose own chain never calls `.log_internal_errors(false)`.
    Unquiet,
    /// `.log_internal_errors(true)`, anywhere.
    Loud,
    /// `fmt::init()` or `fmt::try_init()`: a builder with the default that
    /// cannot be configured at all.
    Unconfigurable,
}

/// One breach: the 1-based line it starts on and what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Finding {
    line: usize,
    breach: Breach,
}

/// What [`log_builder_scan`] found in one file.
#[derive(Debug, Default, PartialEq, Eq)]
struct Scan {
    /// Tracing fmt builders seen, rule-abiding or not.
    builders: usize,
    breaches: Vec<Finding>,
}

/// One token of Rust source: an identifier or number, `::`, or one
/// punctuation character, with the 1-based line it is on.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    text: String,
    line: usize,
}

/// Whether `c` can be part of an identifier or a number.
fn ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `text` as tokens, leaving out whitespace, line and block comments (block
/// comments nest), string literals (raw ones included) and char literals. A
/// lifetime's quote is kept as a token of its own.
fn code_tokens(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let at = |i: usize| chars.get(i).copied();
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut i = 0;
    // Advance past chars[i], counting a line break.
    let step = |i: &mut usize, line: &mut usize| {
        if at(*i) == Some('\n') {
            *line += 1;
        }
        *i += 1;
    };
    while let Some(c) = at(i) {
        let next = at(i + 1);
        if c.is_whitespace() {
            step(&mut i, &mut line);
        } else if c == '/' && next == Some('/') {
            while at(i).is_some_and(|c| c != '\n') {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0usize;
            while at(i).is_some() {
                if at(i) == Some('/') && at(i + 1) == Some('*') {
                    depth += 1;
                    i += 2;
                } else if at(i) == Some('*') && at(i + 1) == Some('/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    step(&mut i, &mut line);
                }
            }
        } else if c == '"' {
            i += 1;
            while let Some(c) = at(i) {
                if c == '\\' {
                    i += 1;
                    step(&mut i, &mut line);
                } else if c == '"' {
                    i += 1;
                    break;
                } else {
                    step(&mut i, &mut line);
                }
            }
        } else if c == '\'' {
            if next == Some('\\') {
                // An escape: skip the quote, the backslash and the escaped
                // character, then up to the closing quote.
                i += 3;
                while at(i).is_some_and(|c| c != '\'') {
                    i += 1;
                }
                i += 1;
            } else if at(i + 2) == Some('\'') {
                i += 3;
            } else {
                // A lifetime or a label.
                tokens.push(Token {
                    text: "'".to_string(),
                    line,
                });
                i += 1;
            }
        } else if ident_char(c) {
            let start = i;
            while at(i).is_some_and(ident_char) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let hashes = chars[i..].iter().take_while(|&&c| c == '#').count();
            if (word == "r" || word == "br") && at(i + hashes) == Some('"') {
                // A raw string: it ends at a quote followed by as many `#`.
                i += hashes + 1;
                while at(i).is_some() {
                    if at(i) == Some('"') && (1..=hashes).all(|k| at(i + k) == Some('#')) {
                        i += hashes + 1;
                        break;
                    }
                    step(&mut i, &mut line);
                }
            } else {
                tokens.push(Token { text: word, line });
            }
        } else if c == ':' && next == Some(':') {
            tokens.push(Token {
                text: "::".to_string(),
                line,
            });
            i += 2;
        } else {
            tokens.push(Token {
                text: c.to_string(),
                line,
            });
            i += 1;
        }
    }
    tokens
}

/// Whether the tokens from `i` on are exactly `parts`.
fn tokens_are(tokens: &[Token], i: usize, parts: &[&str]) -> bool {
    parts
        .iter()
        .enumerate()
        .all(|(k, part)| tokens.get(i + k).is_some_and(|t| t.text == *part))
}

/// If a tracing fmt builder starts at token `i`, the index just after the
/// call that makes it: `fmt()` (qualified or not, never a method `.fmt()`),
/// `fmt::Subscriber::builder()`, `SubscriberBuilder::default()`,
/// `fmt::layer()`, `fmt::Layer::default()` and `fmt::Layer::new()`.
fn builder_start(tokens: &[Token], i: usize) -> Option<usize> {
    let after_fmt_path = i >= 2 && tokens_are(tokens, i - 2, &["fmt", "::"]);
    let before = i.checked_sub(1).and_then(|p| tokens.get(p));
    let is_method_or_item = before.is_some_and(|t| t.text == "." || t.text == "fn");
    if tokens_are(tokens, i, &["fmt", "(", ")"]) && !is_method_or_item {
        return Some(i + 3);
    }
    if tokens_are(tokens, i, &["SubscriberBuilder", "::", "default", "(", ")"]) {
        return Some(i + 5);
    }
    if !after_fmt_path {
        return None;
    }
    if tokens_are(tokens, i, &["layer", "(", ")"]) {
        return Some(i + 3);
    }
    [
        ["Subscriber", "::", "builder", "(", ")"],
        ["Layer", "::", "default", "(", ")"],
        ["Layer", "::", "new", "(", ")"],
    ]
    .iter()
    .any(|parts| tokens_are(tokens, i, parts))
    .then_some(i + 5)
}

/// Whether the builder's own chain, from token `from` to the end of its
/// expression (a `;` or `,` at its own depth, or the bracket that closes
/// around it), calls `.log_internal_errors(false)` at that depth.
fn chain_sets_quiet(tokens: &[Token], from: usize) -> bool {
    let mut depth = 0usize;
    for j in from..tokens.len() {
        match tokens[j].text.as_str() {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" if depth == 0 => return false,
            ")" | "]" | "}" => depth -= 1,
            ";" | "," if depth == 0 => return false,
            "." if depth == 0
                && tokens_are(tokens, j, &[".", "log_internal_errors", "(", "false", ")"]) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Every tracing fmt builder in the Rust source `text`, and each breach of
/// the rule, outside comments and string literals, in file order.
fn log_builder_scan(text: &str) -> Scan {
    let tokens = code_tokens(text);
    let mut scan = Scan::default();
    for i in 0..tokens.len() {
        let line = tokens[i].line;
        if tokens_are(tokens.as_slice(), i, &["fmt", "::", "init", "(", ")"])
            || tokens_are(tokens.as_slice(), i, &["fmt", "::", "try_init", "(", ")"])
        {
            scan.breaches.push(Finding {
                line,
                breach: Breach::Unconfigurable,
            });
        }
        if let Some(after) = builder_start(&tokens, i) {
            scan.builders += 1;
            if !chain_sets_quiet(&tokens, after) {
                scan.breaches.push(Finding {
                    line,
                    breach: Breach::Unquiet,
                });
            }
        }
        if tokens_are(
            tokens.as_slice(),
            i,
            &[".", "log_internal_errors", "(", "true", ")"],
        ) {
            scan.breaches.push(Finding {
                line,
                breach: Breach::Loud,
            });
        }
    }
    scan
}

/// The breaches in `text`, as `(line, breach)` pairs, for short asserts.
fn breaches(text: &str) -> Vec<(usize, Breach)> {
    log_builder_scan(text)
        .breaches
        .iter()
        .map(|f| (f.line, f.breach))
        .collect()
}

/// Assert `text` holds exactly `builders` builders and no breach.
fn assert_clean(text: &str, builders: usize) {
    let scan = log_builder_scan(text);
    assert_eq!(
        scan,
        Scan {
            builders,
            breaches: Vec::new()
        },
        "expected {builders} builder(s) and no breach in:\n{text}"
    );
}

/// Every tracing fmt builder in `src/` drops a line it cannot write instead
/// of reporting it with a panicking `eprintln!`. The scan must see the
/// shared stderr builder, or it is blind and proves nothing.
#[test]
fn every_tracing_fmt_builder_in_src_drops_lines_it_cannot_write() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = tracked::ls_files(
        root,
        &[
            "--",
            "src/*.rs",
            "src/**/*.rs",
            "crates/sipnab-common/src/*.rs",
        ],
    )?;
    let mut builders = 0;
    let mut found = Vec::new();
    let mut shared_seen = false;
    for rel in listed.iter().map(String::as_str) {
        if rel.is_empty() {
            continue;
        }
        let scan = log_builder_scan(&std::fs::read_to_string(root.join(rel))?);
        builders += scan.builders;
        shared_seen |= rel == "src/output/cli_print.rs" && scan.builders == 1;
        found.extend(
            scan.breaches
                .iter()
                .map(|f| format!("{rel}:{} {:?}", f.line, f.breach)),
        );
    }
    assert!(
        shared_seen,
        "the scan must see the one builder in src/output/cli_print.rs"
    );
    assert!(builders >= 3, "saw only {builders} tracing fmt builder(s)");
    assert!(
        found.is_empty(),
        "{} tracing fmt builder(s) would report a failed write with eprintln!, \
         which panics when stderr is closed; call .log_internal_errors(false) \
         in the builder's own chain, or use \
         output::cli_print::stderr_log_subscriber: {found:?}",
        found.len()
    );
    Ok(())
}

/// The shared stderr builder, as written in src/output/cli_print.rs, keeps
/// the rule: the one place the run and its worker get their subscriber.
#[test]
fn the_shared_stderr_builder_keeps_the_rule() -> Result<(), TestError> {
    let path = format!("{}/src/output/cli_print.rs", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path)?;
    assert!(
        text.contains("fn stderr_log_subscriber("),
        "the shared builder is in cli_print.rs"
    );
    assert_clean(&text, 1);
    Ok(())
}

/// The run's subscriber and the worker's both come from the shared builder:
/// neither file builds a fmt subscriber of its own any more.
#[test]
fn the_run_and_its_worker_use_the_shared_stderr_builder() -> Result<(), TestError> {
    let root = env!("CARGO_MANIFEST_DIR");
    for rel in [
        "src/app/bootstrap.rs",
        "src/process_isolation/worker_process.rs",
    ] {
        let text = std::fs::read_to_string(format!("{root}/{rel}"))?;
        assert!(
            text.contains("cli_print::stderr_log_subscriber("),
            "{rel} must take its subscriber from the shared builder"
        );
        assert_eq!(
            log_builder_scan(&text).builders,
            0,
            "{rel} must not build a fmt subscriber of its own"
        );
    }
    Ok(())
}

// Success: builders that keep the rule.

#[test]
fn a_qualified_builder_that_sets_it_on_one_line_is_clean() {
    assert_clean(
        "let s = tracing_subscriber::fmt().log_internal_errors(false).finish();",
        1,
    );
}

#[test]
fn a_multi_line_chain_that_sets_it_in_the_middle_is_clean() {
    assert_clean(
        "let s = tracing_subscriber::fmt()\n    .with_writer(std::io::stderr)\n    \
         .log_internal_errors(false)\n    .compact()\n    .finish();\n",
        1,
    );
}

#[test]
fn a_chain_that_sets_it_last_is_clean() {
    assert_clean(
        "let s = tracing_subscriber::fmt()\n    .with_ansi(false)\n    .log_internal_errors(false);\n",
        1,
    );
}

#[test]
fn a_bare_fmt_call_after_a_use_that_sets_it_is_clean() {
    assert_clean(
        "use tracing_subscriber::fmt;\nlet s = fmt().log_internal_errors(false).finish();\n",
        1,
    );
}

#[test]
fn a_subscriber_builder_that_sets_it_is_clean() {
    assert_clean(
        "let s = tracing_subscriber::fmt::Subscriber::builder().log_internal_errors(false).finish();",
        1,
    );
}

#[test]
fn a_default_subscriber_builder_that_sets_it_is_clean() {
    assert_clean(
        "let s = SubscriberBuilder::default().log_internal_errors(false).finish();",
        1,
    );
}

#[test]
fn a_fmt_layer_that_sets_it_is_clean() {
    assert_clean(
        "let l = tracing_subscriber::fmt::layer().log_internal_errors(false);",
        1,
    );
}

#[test]
fn a_default_fmt_layer_that_sets_it_is_clean() {
    assert_clean(
        "let l = fmt::Layer::default().log_internal_errors(false);",
        1,
    );
}

#[test]
fn a_builder_that_sets_it_and_then_inits_is_clean() {
    assert_clean(
        "tracing_subscriber::fmt().log_internal_errors(false).init();",
        1,
    );
}

#[test]
fn a_builder_passed_straight_to_a_call_that_sets_it_is_clean() {
    assert_clean(
        "let _ = set_global_default(tracing_subscriber::fmt().log_internal_errors(false).finish());",
        1,
    );
}

#[test]
fn spaces_and_line_breaks_inside_the_call_are_still_the_call() {
    assert_clean(
        "let s = tracing_subscriber :: fmt ( )\n    . log_internal_errors (\n        false\n    )\n    .finish();",
        1,
    );
}

#[test]
fn two_builders_that_both_set_it_are_both_counted_and_clean() {
    assert_clean(
        "let a = tracing_subscriber::fmt().log_internal_errors(false).finish();\n\
         let b = tracing_subscriber::fmt::layer().log_internal_errors(false);\n",
        2,
    );
}

// Failure: builders that break the rule, each named at its own line.

#[test]
fn a_qualified_builder_without_it_is_unquiet() {
    assert_eq!(
        breaches("let s = tracing_subscriber::fmt().with_ansi(false).finish();"),
        vec![(1, Breach::Unquiet)],
        "the builder's default reports a failed write with eprintln!"
    );
}

#[test]
fn a_multi_line_chain_without_it_is_named_at_its_first_line() {
    assert_eq!(
        breaches(
            "fn init() {\n    let s = tracing_subscriber::fmt()\n        .with_writer(std::io::stderr)\n        .finish();\n}\n"
        ),
        vec![(2, Breach::Unquiet)],
        "the finding names the line the builder starts on"
    );
}

#[test]
fn a_bare_fmt_call_without_it_is_unquiet() {
    assert_eq!(
        breaches("use tracing_subscriber::fmt;\nlet s = fmt().compact().finish();\n"),
        vec![(2, Breach::Unquiet)],
        "an unqualified fmt() after a use is the same builder"
    );
}

#[test]
fn a_subscriber_builder_without_it_is_unquiet() {
    assert_eq!(
        breaches("let s = fmt::Subscriber::builder().finish();"),
        vec![(1, Breach::Unquiet)],
        "Subscriber::builder() is the same builder as fmt()"
    );
}

#[test]
fn a_default_subscriber_builder_without_it_is_unquiet() {
    assert_eq!(
        breaches("let s = SubscriberBuilder::default().finish();"),
        vec![(1, Breach::Unquiet)],
        "SubscriberBuilder::default() is the same builder as fmt()"
    );
}

#[test]
fn a_fmt_layer_without_it_is_unquiet() {
    assert_eq!(
        breaches("let l = tracing_subscriber::fmt::layer().with_ansi(false);"),
        vec![(1, Breach::Unquiet)],
        "one rule for every fmt builder: a layer states it too"
    );
}

#[test]
fn setting_it_to_true_is_loud() {
    assert_eq!(
        breaches("let s = tracing_subscriber::fmt().log_internal_errors(true).finish();"),
        vec![(1, Breach::Unquiet), (1, Breach::Loud)],
        "true is the default that panics, said out loud"
    );
}

#[test]
fn the_fmt_init_shortcut_cannot_be_configured() {
    assert_eq!(
        breaches("fn main() {\n    tracing_subscriber::fmt::init();\n}\n"),
        vec![(2, Breach::Unconfigurable)],
        "fmt::init() installs the default builder"
    );
}

#[test]
fn the_fmt_try_init_shortcut_cannot_be_configured() {
    assert_eq!(
        breaches("let _ = fmt::try_init();"),
        vec![(1, Breach::Unconfigurable)],
        "fmt::try_init() installs the default builder"
    );
}

#[test]
fn a_builder_that_inits_without_it_is_unquiet() {
    assert_eq!(
        breaches("tracing_subscriber::fmt().with_target(true).init();"),
        vec![(1, Breach::Unquiet)],
        "init() on a builder that never set it"
    );
}

#[test]
fn a_value_that_is_not_the_literal_false_is_unquiet() {
    assert_eq!(
        breaches("let s = tracing_subscriber::fmt().log_internal_errors(quiet).finish();"),
        vec![(1, Breach::Unquiet)],
        "only the literal false can be checked here"
    );
}

#[test]
fn setting_it_in_a_later_statement_does_not_count() {
    assert_eq!(
        breaches("let b = tracing_subscriber::fmt();\nlet b = b.log_internal_errors(false);\n"),
        vec![(1, Breach::Unquiet)],
        "the rule is on the builder's own chain"
    );
}

#[test]
fn setting_it_inside_an_argument_does_not_count() {
    assert_eq!(
        breaches(
            "let s = tracing_subscriber::fmt().with_writer(move || other.log_internal_errors(false)).finish();"
        ),
        vec![(1, Breach::Unquiet)],
        "a call inside an argument is not on this builder"
    );
}

#[test]
fn a_neighbor_that_sets_it_does_not_cover_a_builder_that_does_not() {
    assert_eq!(
        breaches(
            "let pair = (tracing_subscriber::fmt().finish(), tracing_subscriber::fmt().log_internal_errors(false).finish());"
        ),
        vec![(1, Breach::Unquiet)],
        "the first builder's chain ends at the comma"
    );
}

// Edge: text that only looks like a builder, and where findings land.

#[test]
fn a_builder_in_a_line_comment_is_not_code() {
    assert_clean(
        "// let s = tracing_subscriber::fmt().finish();\nlet x = 1;\n",
        0,
    );
}

#[test]
fn a_builder_in_a_doc_comment_is_not_code() {
    assert_clean(
        "/// Unlike `tracing_subscriber::fmt::init()`, this sets it.\nfn f() {}\n",
        0,
    );
}

#[test]
fn a_builder_in_a_block_comment_is_not_code() {
    assert_clean(
        "/* tracing_subscriber::fmt().finish();\n   fmt::init(); */\nlet x = 1;\n",
        0,
    );
}

#[test]
fn a_nested_block_comment_ends_at_its_own_close() {
    assert_eq!(
        breaches("/* outer /* inner */ still a comment fmt() */\nlet s = fmt().finish();\n"),
        vec![(2, Breach::Unquiet)],
        "Rust block comments nest; the code after them is scanned"
    );
}

#[test]
fn a_builder_in_a_string_literal_is_not_code() {
    assert_clean(
        "let hint = \"use tracing_subscriber::fmt().finish() or fmt::init()\";\n",
        0,
    );
}

#[test]
fn a_builder_in_a_raw_string_is_not_code() {
    assert_clean(
        "let hint = r#\"say \"tracing_subscriber::fmt().finish()\" here\"#;\n",
        0,
    );
}

#[test]
fn an_escaped_quote_does_not_end_a_string() {
    assert_clean("let hint = \"a \\\" then fmt() inside\";\n", 0);
}

#[test]
fn a_quote_char_literal_does_not_open_a_string() {
    assert_eq!(
        breaches("let q = '\"';\nlet s = tracing_subscriber::fmt().finish();\n"),
        vec![(2, Breach::Unquiet)],
        "'\"' is a char, and the builder after it is code"
    );
}

#[test]
fn a_lifetime_is_not_a_char_literal() {
    assert_eq!(
        breaches("fn f(x: &'static str) {}\nlet s = tracing_subscriber::fmt().finish();\n"),
        vec![(2, Breach::Unquiet)],
        "'static is a lifetime with no closing quote; the builder after it is code"
    );
}

#[test]
fn a_display_impl_is_not_a_builder() {
    assert_clean(
        "trait Shape {\n    fn fmt();\n}\nimpl std::fmt::Display for X {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        self.0.fmt(f)\n    }\n}\n",
        0,
    );
}

#[test]
fn a_method_named_fmt_is_not_a_builder() {
    assert_clean("let r = value.fmt();\nlet t = other . fmt ( );\n", 0);
}

#[test]
fn text_with_no_builder_scans_to_nothing() {
    assert_clean("", 0);
}

#[test]
fn each_breach_is_named_at_its_own_line_in_order() {
    assert_eq!(
        breaches(
            "let a = tracing_subscriber::fmt().finish();\nlet ok = tracing_subscriber::fmt().log_internal_errors(false).finish();\n\nlet c = fmt::try_init();\n"
        ),
        vec![(1, Breach::Unquiet), (4, Breach::Unconfigurable)],
        "one finding per breach, at its line, in file order"
    );
}

// ── No span in src: a span field that fails to format is eprintln!'d ────
//
// TRACING-SPAN-FORMAT-ERROR-EPRINTLN. tracing-subscriber 0.3.23,
// src/fmt/fmt_layer.rs, `on_new_span`: when a NEW SPAN's fields fail to
// format, it calls `eprintln!("[tracing-subscriber] Unable to format the
// following event, ignoring: ...")` with no `log_internal_errors` check, so
// the setting above does not reach it, and that `eprintln!` panics when
// stderr cannot be written. An EVENT whose fields fail to format is reported
// only when `log_internal_errors` is true, which the rule above keeps false;
// `on_record` ignores the error. A field fails to format only when its
// `Debug`/`Display` impl returns `Err` into a `String`, which never fails.
//
// Checked 2026-11-18: no file in `src/` creates a span, and no `Debug` or
// `Display` impl in `src/` produces `fmt::Error`; the one place that builds
// it is a `fmt::Write` sink (src/tui/call_list.rs `AddrText`). So no sipnab
// type can reach that `eprintln!`. The two rules below hold both facts. A
// span added later has to show that every field it records formats without
// error, and then be listed here.

/// What kind of span creation [`span_sites`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpanSite {
    /// `span!`, `trace_span!` to `error_span!`, qualified or not.
    Macro,
    /// `#[instrument]` or `#[tracing::instrument]`.
    Attribute,
    /// `Span::new`, `Span::new_root` or `Span::child_of`.
    Constructor,
}

/// Every place `text` creates a tracing span, as (1-based line, kind), in
/// file order. Comments and string literals are not code.
fn span_sites(text: &str) -> Vec<(usize, SpanSite)> {
    const MACROS: [&str; 6] = [
        "span",
        "trace_span",
        "debug_span",
        "info_span",
        "warn_span",
        "error_span",
    ];
    const CONSTRUCTORS: [&str; 3] = ["new", "new_root", "child_of"];
    let tokens = code_tokens(text);
    let mut sites = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        let after_dot = i > 0 && tokens[i - 1].text == ".";
        if MACROS.contains(&t.text.as_str()) && !after_dot && tokens_are(&tokens, i + 1, &["!"]) {
            sites.push((t.line, SpanSite::Macro));
        } else if t.text == "#"
            && (tokens_are(&tokens, i + 1, &["[", "instrument"])
                || tokens_are(&tokens, i + 1, &["[", "tracing", "::", "instrument"]))
        {
            sites.push((t.line, SpanSite::Attribute));
        } else if t.text == "Span"
            && tokens_are(&tokens, i + 1, &["::"])
            && tokens
                .get(i + 2)
                .is_some_and(|n| CONSTRUCTORS.contains(&n.text.as_str()))
            && tokens_are(&tokens, i + 3, &["("])
        {
            sites.push((t.line, SpanSite::Constructor));
        }
    }
    sites
}

/// Every line on which `text` names `fmt::Error` outside the body of an
/// `impl ... Write for ...` block. Comments and strings are not code.
fn fmt_error_outside_write_sinks(text: &str) -> Vec<usize> {
    let tokens = code_tokens(text);
    let mut found = Vec::new();
    let mut depth = 0usize;
    // The brace depth inside which a Write impl's body is open.
    let mut sink_body: Option<usize> = None;
    let mut i = 0;
    while let Some(t) = tokens.get(i) {
        match t.text.as_str() {
            "impl" if sink_body.is_none() => {
                // The header runs to the impl's opening brace.
                let open = (i..tokens.len()).find(|&k| tokens[k].text == "{");
                if let Some(open) = open {
                    let header = &tokens[i..open];
                    let is_sink = header
                        .windows(2)
                        .any(|w| w[0].text == "Write" && w[1].text == "for");
                    if is_sink {
                        sink_body = Some(depth + 1);
                    }
                }
            }
            "{" => depth += 1,
            "}" => {
                if sink_body == Some(depth) {
                    sink_body = None;
                }
                depth = depth.saturating_sub(1);
            }
            "fmt" if sink_body.is_none() && tokens_are(&tokens, i + 1, &["::", "Error"]) => {
                found.push(t.line);
            }
            _ => {}
        }
        i += 1;
    }
    found
}

/// The tracked Rust files under src/.
fn src_files(root: &std::path::Path) -> Result<Vec<String>, TestError> {
    Ok(tracked::ls_files(
        root,
        &[
            "--",
            "src/*.rs",
            "src/**/*.rs",
            "crates/sipnab-common/src/*.rs",
        ],
    )?
    .into_iter()
    .filter(|rel| !rel.is_empty())
    .collect())
}

/// Assert `text` creates no span.
fn assert_no_span(text: &str) {
    assert_eq!(span_sites(text), Vec::new(), "no span in:\n{text}");
}

/// Assert `text` creates exactly one span, of `kind`, on line `line`.
fn assert_one_span(text: &str, line: usize, kind: SpanSite) {
    assert_eq!(span_sites(text), vec![(line, kind)], "one span in:\n{text}");
}

// SUCCESS: src/ as it is, and code that is not a span.

/// No file in src/ creates a span, so no span field reaches the `eprintln!`
/// in `on_new_span`.
#[test]
fn no_file_in_src_creates_a_tracing_span() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = src_files(root)?;
    assert!(files.len() > 300, "the scan saw only {} files", files.len());
    let mut found = Vec::new();
    for rel in &files {
        for (line, kind) in span_sites(&std::fs::read_to_string(root.join(rel))?) {
            found.push(format!("{rel}:{line} {kind:?}"));
        }
    }
    assert!(
        found.is_empty(),
        "a span whose field fails to format makes tracing-subscriber call \
         eprintln!, which panics when stderr is closed, and no setting turns \
         that off; show that each field formats without error and list the \
         span in tests/closed_stderr_test.rs: {found:?}"
    );
    Ok(())
}

/// No `Debug` or `Display` impl in src/ produces `fmt::Error`: only a
/// `fmt::Write` sink does, and nothing formats a field into one.
#[test]
fn no_fmt_impl_in_src_produces_fmt_error() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    let mut sink_seen = false;
    for rel in src_files(root)? {
        let text = std::fs::read_to_string(root.join(&rel))?;
        sink_seen |= rel == "src/tui/call_list.rs" && text.contains("ok_or(std::fmt::Error)");
        for line in fmt_error_outside_write_sinks(&text) {
            found.push(format!("{rel}:{line}"));
        }
    }
    assert!(
        sink_seen,
        "the scan must see the AddrText sink that builds fmt::Error"
    );
    assert!(
        found.is_empty(),
        "a fmt impl that returns fmt::Error makes any span or event field of \
         its type fail to format: {found:?}"
    );
    Ok(())
}

/// The AddrText sink is inside its `fmt::Write` impl, so it is not flagged.
#[test]
fn the_addr_text_sink_is_a_write_impl() -> Result<(), TestError> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("src/tui/call_list.rs"))?;
    assert_eq!(
        fmt_error_outside_write_sinks(&text),
        Vec::<usize>::new(),
        "AddrText builds fmt::Error only inside impl std::fmt::Write"
    );
    Ok(())
}

#[test]
fn an_event_macro_is_not_a_span() {
    assert_no_span("tracing::info!(\"read {} frames\", n);");
}

#[test]
fn an_event_with_fields_is_not_a_span() {
    assert_no_span("tracing::warn!(peer = ?addr, code = %c, \"refused\");");
}

#[test]
fn attaching_with_instrument_is_not_creating() {
    assert_no_span("let f = fut.instrument(current);");
}

#[test]
fn a_function_named_span_is_not_a_span() {
    assert_no_span("fn span(&self) -> Range<u32> { self.line_span.clone() }");
}

#[test]
fn the_current_span_is_not_a_new_one() {
    assert_no_span("let s = tracing::Span::current();");
}

#[test]
fn a_disabled_span_has_no_fields() {
    assert_no_span("let s = tracing::Span::none();");
}

#[test]
fn a_variable_named_instrument_is_not_an_attribute() {
    assert_no_span("let instrument = 3; let x = instrument + 1;");
}

#[test]
fn other_attributes_are_not_spans() {
    assert_no_span("#[test]\n#[derive(Debug)]\n#[cfg(feature = \"instrument\")]\nfn f() {}");
}

#[test]
fn a_macro_whose_name_ends_in_span_is_not_one() {
    assert_no_span("my_span!(x); info_spans!(y);");
}

#[test]
fn a_span_in_a_line_comment_is_not_code() {
    assert_no_span("// let s = tracing::info_span!(\"x\", v = ?v);\nlet a = 1;");
}

#[test]
fn a_span_in_a_doc_comment_is_not_code() {
    assert_no_span("/// Use `#[instrument]` or `debug_span!` here.\nfn f() {}");
}

#[test]
fn a_span_in_a_block_comment_is_not_code() {
    assert_no_span("/* tracing::span!(Level::INFO, \"x\") /* nested */ */ let a = 1;");
}

#[test]
fn a_span_in_a_string_is_not_code() {
    assert_no_span("let s = \"debug_span!(\\\"x\\\")\";");
}

#[test]
fn a_span_in_a_raw_string_is_not_code() {
    assert_no_span("let s = r#\"#[instrument] info_span!(\"x\")\"#;");
}

#[test]
fn empty_text_has_no_span() {
    assert_no_span("");
}

// FAILURE: every way to create a span is found.

#[test]
fn a_qualified_info_span_is_found() {
    assert_one_span(
        "let s = tracing::info_span!(\"x\", v = ?v);",
        1,
        SpanSite::Macro,
    );
}

#[test]
fn a_bare_info_span_is_found() {
    assert_one_span("let s = info_span!(\"x\");", 1, SpanSite::Macro);
}

#[test]
fn a_debug_span_is_found() {
    assert_one_span("let s = tracing::debug_span!(\"x\");", 1, SpanSite::Macro);
}

#[test]
fn a_trace_span_is_found() {
    assert_one_span("let s = trace_span!(\"x\");", 1, SpanSite::Macro);
}

#[test]
fn a_warn_span_is_found() {
    assert_one_span("let s = warn_span!(\"x\");", 1, SpanSite::Macro);
}

#[test]
fn an_error_span_is_found() {
    assert_one_span("let s = error_span!(\"x\");", 1, SpanSite::Macro);
}

#[test]
fn a_qualified_span_macro_is_found() {
    assert_one_span(
        "let s = tracing::span!(tracing::Level::INFO, \"x\", id = %id);",
        1,
        SpanSite::Macro,
    );
}

#[test]
fn a_bare_span_macro_is_found() {
    assert_one_span("let s = span!(Level::INFO, \"x\");", 1, SpanSite::Macro);
}

#[test]
fn an_instrument_attribute_is_found() {
    assert_one_span("#[instrument]\nfn f(x: u8) {}", 1, SpanSite::Attribute);
}

#[test]
fn a_qualified_instrument_attribute_is_found() {
    assert_one_span(
        "#[tracing::instrument(skip_all)]\nasync fn f() {}",
        1,
        SpanSite::Attribute,
    );
}

#[test]
fn an_instrument_attribute_with_fields_is_found() {
    assert_one_span(
        "#[instrument(fields(peer = ?addr))]\nfn f() {}",
        1,
        SpanSite::Attribute,
    );
}

#[test]
fn a_span_constructor_is_found() {
    assert_one_span(
        "let s = tracing::Span::new(meta, &values);",
        1,
        SpanSite::Constructor,
    );
}

#[test]
fn a_root_span_constructor_is_found() {
    assert_one_span(
        "let s = Span::new_root(meta, &values);",
        1,
        SpanSite::Constructor,
    );
}

#[test]
fn a_child_span_constructor_is_found() {
    assert_one_span(
        "let s = Span::child_of(parent, meta, &values);",
        1,
        SpanSite::Constructor,
    );
}

#[test]
fn a_span_in_a_test_module_is_found() {
    assert_one_span(
        "#[cfg(test)]\nmod tests {\n    fn t() { let _s = info_span!(\"t\"); }\n}",
        3,
        SpanSite::Macro,
    );
}

#[test]
fn fmt_error_in_a_display_impl_is_found() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "impl fmt::Display for X {\n    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n        Err(fmt::Error)\n    }\n}"
        ),
        vec![3],
        "a Display impl that returns fmt::Error"
    );
}

#[test]
fn std_fmt_error_in_a_debug_impl_is_found() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "impl std::fmt::Debug for X {\n    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        Err(std::fmt::Error)\n    }\n}"
        ),
        vec![3],
        "a Debug impl that returns std::fmt::Error"
    );
}

#[test]
fn core_fmt_error_is_found() {
    assert_eq!(
        fmt_error_outside_write_sinks("fn f() -> core::fmt::Result { Err(core::fmt::Error) }"),
        vec![1],
        "core::fmt::Error in a free function"
    );
}

#[test]
fn fmt_error_mapped_from_another_error_is_found() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "impl Display for Y {\n    fn fmt(&self, f: &mut Formatter) -> fmt::Result {\n        let v = self.load().map_err(|_| fmt::Error)?;\n        write!(f, \"{v}\")\n    }\n}"
        ),
        vec![3],
        "a fallible step mapped to fmt::Error"
    );
}

// EDGE: positions, nesting and the write-sink exemption.

#[test]
fn spans_are_reported_at_their_lines_in_order() {
    assert_eq!(
        span_sites(
            "let a = 1;\nlet s = debug_span!(\"a\");\n\n#[instrument]\nfn f() {}\nlet t = Span::new(m, &v);"
        ),
        vec![
            (2, SpanSite::Macro),
            (4, SpanSite::Attribute),
            (6, SpanSite::Constructor)
        ],
        "every site, at its line, in file order"
    );
}

#[test]
fn a_multi_line_span_is_named_at_its_first_line() {
    assert_one_span(
        "let s = tracing::info_span!(\n    \"x\",\n    v = ?v,\n);",
        1,
        SpanSite::Macro,
    );
}

#[test]
fn space_before_the_bang_is_still_a_span() {
    assert_one_span("let s = info_span !(\"x\");", 1, SpanSite::Macro);
}

#[test]
fn spaces_inside_the_attribute_are_still_it() {
    assert_one_span("# [ instrument ]\nfn f() {}", 1, SpanSite::Attribute);
}

#[test]
fn a_span_after_a_nested_block_comment_is_found() {
    assert_one_span(
        "/* a /* b */ c */\nlet s = trace_span!(\"x\");",
        2,
        SpanSite::Macro,
    );
}

#[test]
fn a_span_after_an_escaped_quote_is_found() {
    assert_one_span(
        "let q = \"a\\\"b\"; let s = warn_span!(\"x\");",
        1,
        SpanSite::Macro,
    );
}

#[test]
fn a_span_after_a_lifetime_is_found() {
    assert_one_span(
        "fn f<'a>(x: &'a str) { let s = error_span!(\"x\"); }",
        1,
        SpanSite::Macro,
    );
}

#[test]
fn fmt_error_inside_a_write_impl_is_exempt() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "impl std::fmt::Write for Sink {\n    fn write_str(&mut self, s: &str) -> std::fmt::Result {\n        self.room(s.len()).ok_or(std::fmt::Error)?;\n        Ok(())\n    }\n}"
        ),
        Vec::<usize>::new(),
        "a fmt::Write sink may refuse bytes"
    );
}

#[test]
fn the_exemption_ends_with_the_write_impl() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "impl fmt::Write for Sink {\n    fn write_str(&mut self, _: &str) -> fmt::Result { Err(fmt::Error) }\n}\nimpl fmt::Display for Z {\n    fn fmt(&self, _: &mut fmt::Formatter) -> fmt::Result { Err(fmt::Error) }\n}"
        ),
        vec![5],
        "only the Display impl after the sink is flagged"
    );
}

#[test]
fn a_write_impl_with_nested_blocks_stays_exempt_to_its_end() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "impl Write for S {\n    fn write_str(&mut self, s: &str) -> fmt::Result {\n        if s.is_empty() { return Ok(()); }\n        Err(fmt::Error)\n    }\n}\nfn g() -> fmt::Result { Err(fmt::Error) }"
        ),
        vec![7],
        "the free function after the impl is flagged"
    );
}

#[test]
fn fmt_result_and_formatter_are_not_fmt_error() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "fn f(x: &mut fmt::Formatter) -> fmt::Result { write!(x, \"a\") }"
        ),
        Vec::<usize>::new(),
        "fmt::Result is not fmt::Error"
    );
}

#[test]
fn fmt_error_in_comments_and_strings_is_not_code() {
    assert_eq!(
        fmt_error_outside_write_sinks(
            "// Err(fmt::Error)\n/* fmt::Error */\nlet s = \"fmt::Error\";"
        ),
        Vec::<usize>::new(),
        "comments and strings"
    );
}

#[test]
fn an_io_error_named_error_is_not_fmt_error() {
    assert_eq!(
        fmt_error_outside_write_sinks("fn f() -> io::Result<()> { Err(io::Error::other(\"x\")) }"),
        Vec::<usize>::new(),
        "io::Error is not fmt::Error"
    );
}
