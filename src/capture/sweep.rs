// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which of these capture files hold dialogs a filter selects, read without
//! touching the stores of the run that asks.
//!
//! The sweep the MCP `find_in_captures` tool runs on a job thread
//! ([`crate::mcp::sweep`]) and `--find-in-files` runs in the foreground: a
//! scratch store per file, the filter applied, the asking run's stores
//! untouched. What the two surfaces share is here, in one place: the loop
//! ([`sweep_files`]), the outcome and its `complete` rule ([`outcome`]), and
//! the reasons a sweep stops ([`stop_reason`]).
//!
//! # A partial sweep must never read as a complete one
//!
//! A sweep that reports "no matches" when it stopped early, or when it could
//! not open one of the files, tells the caller the call is not there. So
//! [`SweepOutcome::complete`] is false whenever ANY file went unexamined, for
//! any reason, and [`SweepOutcome::unreadable`] names each one with why.
//! "Not found" is only trustworthy when `complete` is true.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use parking_lot::RwLock;
use serde::Serialize;

/// Longest reason string reported for a file that could not be read.
///
/// The text comes from the OS and from libpcap, and it reaches an agent's
/// context. Bounded for the reason every other borrowed string here is.
pub const MAX_REASON_CHARS: usize = 200;

/// How the reason begins for a file that was read, and not all of it.
pub const READ_IN_PART: &str = "read in part: ";

/// Why a sweep stopped before examining every candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[serde(rename_all = "kebab-case")]
pub enum StoppedBecause {
    /// The wall-clock deadline passed.
    Deadline,
    /// The file limit was reached.
    MaxFiles,
    /// `cancel_find_in_captures` stopped it.
    Canceled,
    /// The process is shutting down.
    Shutdown,
}

impl StoppedBecause {
    /// The name the response spells it with.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::MaxFiles => "max-files",
            Self::Canceled => "canceled",
            Self::Shutdown => "shutdown",
        }
    }
}

/// A file the sweep could not examine, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct UnreadableFile {
    /// The file's name, never its path.
    pub filename: String,
    /// What went wrong, bounded to [`MAX_REASON_CHARS`].
    pub reason: String,
}

/// What one sweep found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct SweepOutcome {
    /// Files with at least one dialog the filter selected.
    pub matches: Vec<FileMatch>,
    /// Files opened and read to the end.
    pub files_examined: usize,
    /// Candidates the root held.
    pub files_total: usize,
    /// Files the sweep could not read, or read only in part (a truncated file,
    /// encrypted TLS records), each with its reason. Never a silent skip: a file nobody looked in is the reason a "not found" can lie.
    pub unreadable: Vec<UnreadableFile>,
    /// Why the sweep stopped early, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_because: Option<StoppedBecause>,
    /// True only when every candidate was examined and read whole.
    ///
    /// **Read this before believing an empty `matches`.** A bounded sweep that
    /// stopped early, or that could not open a file, has not shown the call is
    /// absent — only that it did not find it in what it managed to read.
    pub complete: bool,
}

/// One file that held something the filter selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct FileMatch {
    /// The file's name, never its path.
    pub filename: String,
    /// How many dialogs in it the filter selected.
    pub dialogs_matched: usize,
    /// The first matching Call-ID, so a caller can go straight to
    /// `open_capture` with something to look for.
    pub first_call_id: Option<String>,
}

/// Build an outcome, deciding `complete` from the evidence rather than from a
/// caller's opinion of it.
///
/// The one place that decision is made. Two callers computing it separately is
/// how one of them comes to report a truncated sweep as exhaustive — and the
/// whole value of the field is that it can be trusted.
#[must_use]
pub fn outcome(
    matches: Vec<FileMatch>,
    files_examined: usize,
    files_total: usize,
    unreadable: Vec<UnreadableFile>,
    stopped_because: Option<StoppedBecause>,
) -> SweepOutcome {
    // Complete means EVERY candidate was examined and every one was readable.
    // A match does not excuse a truncation: on a rotated spool a call that
    // spans a rotation is in two files, so finding it in one says nothing
    // about the other.
    let complete =
        stopped_because.is_none() && unreadable.is_empty() && files_examined == files_total;
    SweepOutcome {
        matches,
        files_examined,
        files_total,
        unreadable,
        stopped_because,
        complete,
    }
}

/// Record one file the sweep could not read.
///
/// Never a silent skip. The file nobody could open is exactly the one that
/// might hold the call, and counting it as examined would let a "not found"
/// lie.
#[must_use]
pub fn unreadable_file(filename: &str, reason: &str) -> UnreadableFile {
    UnreadableFile {
        filename: bound(filename),
        reason: bound(reason),
    }
}

/// Bound one borrowed string and strip what a terminal would act on.
#[must_use]
pub fn bound(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect()
}

/// Why a running sweep must stop now, or `None` to go on.
///
/// The one rule, asked before every file and before every packet. A shutdown
/// wins over a cancel and a cancel over the deadline, so the reason reported
/// is the one the caller can act on least: a process that is stopping is
/// stopping whatever the agent asked.
#[must_use]
pub fn stop_reason(
    shutdown: bool,
    canceled: bool,
    elapsed_ms: u64,
    deadline_ms: u64,
) -> Option<StoppedBecause> {
    if shutdown {
        Some(StoppedBecause::Shutdown)
    } else if canceled {
        Some(StoppedBecause::Canceled)
    } else if elapsed_ms >= deadline_ms {
        Some(StoppedBecause::Deadline)
    } else {
        None
    }
}

/// What one sweep reads: the files and the filter a dialog must match.
pub struct SweepInput<'a> {
    /// The files to open, in the order to open them.
    pub candidates: &'a [PathBuf],
    /// The filter a dialog must match.
    pub filter: &'a crate::sip::dsl::FilterExpr,
    /// Dialog and stream capacity of each file's scratch stores.
    pub row_cap: usize,
    /// The pipeline options each file is classified with.
    pub options: &'a crate::pipeline::PipelineOptions,
    /// Files to open before stopping with [`StoppedBecause::MaxFiles`].
    pub max_files: usize,
}

/// How a sweep is told to stop, and told about its progress.
pub struct SweepControl<'a> {
    /// Asked before each file: why to stop now, or `None` to go on.
    pub between_files: &'a dyn Fn() -> Option<StoppedBecause>,
    /// Asked before each packet inside a file, so a stop ends a long read too.
    pub inside_file: &'a dyn Fn() -> Option<StoppedBecause>,
    /// Told how many files have been read to the end, after each one.
    pub examined: &'a dyn Fn(usize),
}

/// Read each candidate into scratch stores and count the dialogs the filter
/// selects, within the input's file limit and until the control says stop.
///
/// A file that cannot be read is named in [`SweepOutcome::unreadable`],
/// never skipped in silence; a read the control ended is a stopped sweep,
/// not an unreadable file. [`outcome`] decides `complete`.
#[must_use]
pub fn sweep_files(input: &SweepInput<'_>, control: &SweepControl<'_>) -> SweepOutcome {
    sweep_opened_files(input, control, None)
}

/// [`sweep_files`] over candidates opened up front: `opened` holds one open
/// result per candidate, in order, and each file is read through its
/// descriptor, never by its path. A candidate that did not open is reported
/// unreadable with the error its open gave. `None` reads every file by path.
pub fn sweep_opened_files(
    input: &SweepInput<'_>,
    control: &SweepControl<'_>,
    opened: Option<&[std::io::Result<std::fs::File>]>,
) -> SweepOutcome {
    sweep_with(input, control, opened, false)
}

/// [`sweep_files`] over canonical candidate paths, each opened when its turn
/// comes through no symbolic link in any component ([`crate::no_links`])
/// and read through that descriptor. A candidate a link was swapped into
/// after it was listed is reported unreadable rather than followed.
#[must_use]
pub fn sweep_files_no_links(input: &SweepInput<'_>, control: &SweepControl<'_>) -> SweepOutcome {
    sweep_with(input, control, None, true)
}

/// The sweep loop: each candidate read through its entry in `opened`, or,
/// with `no_links`, through a descriptor [`crate::no_links::open`] returns
/// for it, or else by its path.
fn sweep_with(
    input: &SweepInput<'_>,
    control: &SweepControl<'_>,
    opened: Option<&[std::io::Result<std::fs::File>]>,
    no_links: bool,
) -> SweepOutcome {
    let mut matches = Vec::new();
    let mut unreadable = Vec::new();
    let mut examined = 0usize;
    let mut stopped = None;
    for (index, path) in input.candidates.iter().enumerate() {
        if examined >= input.max_files {
            stopped = Some(StoppedBecause::MaxFiles);
            break;
        }
        // Before each file as well as inside it: a file the sweep never
        // opens costs nothing to skip.
        if let Some(reason) = (control.between_files)() {
            stopped = Some(reason);
            break;
        }
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        // A scratch pair per file. The active stores are never touched:
        // that is the whole difference between this and `open_capture`,
        // and it is what lets a caller keep every cursor it holds.
        let scratch_dialogs = Arc::new(RwLock::new(crate::sip::dialog_store::DialogStore::new(
            input.row_cap,
            false,
        )));
        let scratch_streams = Arc::new(RwLock::new(crate::rtp::stream_store::StreamStore::new(
            input.row_cap,
        )));
        let stop = || (control.inside_file)().map(|r| format!("sweep stopped: {}", r.as_str()));
        // The capture layer's reader, not `mcp::load`'s wrapper: that one
        // records a partial read against the LOADED capture's completeness,
        // and a scratch file this sweep stopped reading says nothing about
        // the capture an agent is working in.
        let fresh = no_links.then(|| crate::no_links::open(path, crate::no_links::Access::Read));
        let held = fresh
            .as_ref()
            .or_else(|| opened.and_then(|files| files.get(index)));
        let file = match held {
            Some(Err(e)) => {
                unreadable.push(unreadable_file(&filename, &e.to_string()));
                continue;
            }
            Some(Ok(file)) => Some(file),
            None => None,
        };
        // Untallied: what this file holds is said about this file, below, and
        // is no part of what the loaded capture lost or could not decode.
        let read = crate::capture::untallied(|| {
            crate::capture::replay::read_member_into_stores_until(
                crate::capture::file::Member::of(path, file),
                input.options,
                &scratch_dialogs,
                &scratch_streams,
                &AtomicU64::new(0),
                &stop,
            )
        });
        // Read, and still able to hide the call: its dialogs count, and so does
        // what stayed unread.
        let partial = read.why_partial();
        if let Some(e) = read.error {
            // A read the sweep itself ended is a stopped sweep, not an
            // unreadable file: the file was fine.
            if let Some(reason) = (control.between_files)() {
                stopped = Some(reason);
                break;
            }
            unreadable.push(unreadable_file(&filename, &e));
            continue;
        }
        examined += 1;
        (control.examined)(examined);
        if let Some(why) = partial {
            unreadable.push(unreadable_file(&filename, &format!("{READ_IN_PART}{why}")));
        }

        let ds = scratch_dialogs.read();
        let ss = scratch_streams.read();
        let capture = crate::rtp::diagnosis::CaptureMedia::of_store(&ss);
        // Built from the SCRATCH store, so a MOS filter reads this file's
        // own RTCP rather than the loaded capture's -- the whole point
        // being that the two are never mixed.
        let delay = crate::rtp::quality::MosDelay::from_capture(&ss);
        let mut hits = 0usize;
        let mut first_call_id = None;
        for d in ds.iter() {
            let streams: Vec<&crate::rtp::stream::RtpStream> = ss.streams_for(&d.call_id).collect();
            if input.filter.matches_dialog(d, &streams, capture, delay) {
                hits += 1;
                if first_call_id.is_none() {
                    first_call_id = Some(d.call_id.clone());
                }
            }
        }
        if hits > 0 {
            matches.push(FileMatch {
                filename,
                dialogs_matched: hits,
                // A Call-ID is attacker-chosen text, and it is also the
                // handle the caller feeds straight to `open_capture` --
                // the same trade `MESSAGE_VERBATIM_FIELDS` records for
                // `call_id`, so it travels verbatim and the response-level
                // provenance note covers it.
                first_call_id,
            });
        }
    }
    outcome(
        matches,
        examined,
        input.candidates.len(),
        unreadable,
        stopped,
    )
}

#[cfg(test)]
mod opened_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// The Call-ID of the one call in `sip-rtp-g711.pcap`.
    const CALL: &str = "1-1966@10.0.2.20";

    /// Copies of two fixtures in a new directory: the one that holds `CALL`
    /// first.
    fn spool() -> Result<(tempfile::TempDir, Vec<PathBuf>), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let samples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples");
        let mut paths = Vec::new();
        for name in ["sip-rtp-g711.pcap", "sip-problem-call.pcap"] {
            let path = dir.path().join(name);
            std::fs::copy(samples.join(name), &path).map_err(|e| format!("copy: {e:?}"))?;
            paths.push(path);
        }
        Ok((dir, paths))
    }

    /// Sweep `candidates` for `CALL`, through `opened` when it is given.
    fn swept(
        candidates: &[PathBuf],
        opened: Option<&[std::io::Result<std::fs::File>]>,
    ) -> Result<SweepOutcome, TestError> {
        let filter = crate::sip::dsl::FilterExpr::parse(&format!("call_id == \"{CALL}\""))
            .map_err(|e| format!("filter: {e:#}"))?;
        Ok(sweep_opened_files(
            &SweepInput {
                candidates,
                filter: &filter,
                row_cap: 1000,
                options: &crate::pipeline::PipelineOptions::default(),
                max_files: candidates.len(),
            },
            &SweepControl {
                between_files: &|| None,
                inside_file: &|| None,
                examined: &|_| {},
            },
            opened,
        ))
    }

    fn names(matches: &[FileMatch]) -> Vec<&str> {
        matches.iter().map(|m| m.filename.as_str()).collect()
    }

    #[test]
    fn opened_files_are_swept_with_their_paths_gone() -> Result<(), TestError> {
        let (_dir, paths) = spool()?;
        let by_path = swept(&paths, None)?;
        let opened = crate::capture::file::open_set_up_front(&paths);
        for path in &paths {
            std::fs::remove_file(path).map_err(|e| format!("remove: {e:?}"))?;
        }
        let answer = swept(&paths, Some(&opened))?;
        assert_eq!(
            names(&answer.matches),
            ["sip-rtp-g711.pcap"],
            "the call was found through the descriptor"
        );
        assert_eq!(answer.files_examined, 2, "both files were read");
        assert!(answer.unreadable.is_empty(), "none was unreadable");
        assert_eq!(
            names(&answer.matches),
            names(&by_path.matches),
            "the sweep through descriptors is the one by path"
        );
        Ok(())
    }

    #[test]
    fn a_candidate_that_did_not_open_is_unreadable_with_the_opens_error() -> Result<(), TestError> {
        let (dir, mut paths) = spool()?;
        paths.push(dir.path().join("absent.pcap"));
        let opened = crate::capture::file::open_set_up_front(&paths);
        let answer = swept(&paths, Some(&opened))?;
        assert_eq!(answer.files_examined, 2, "the two that opened were read");
        assert_eq!(answer.unreadable.len(), 1, "one did not open");
        assert_eq!(answer.unreadable[0].filename, "absent.pcap", "it is named");
        assert!(
            answer.unreadable[0].reason.contains("No such file"),
            "with the error its open gave: {}",
            answer.unreadable[0].reason
        );
        Ok(())
    }

    /// A file read only in part cannot prove a call absent: encrypted records
    /// may hold it, and so may the end a truncated file lost. Its own calls
    /// still count, and the loaded capture's counters do not move.
    #[test]
    fn a_file_read_in_part_leaves_the_sweep_incomplete() -> Result<(), TestError> {
        let (dir, mut paths) = spool()?;
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let tls = dir.path().join("tls.pcap");
        std::fs::copy(fixtures.join("tls_unread/tls13_gcm.pcap"), &tls)?;
        let whole = std::fs::read(&paths[0])?;
        std::fs::write(&paths[0], &whole[..whole.len() - 10])?;
        paths.push(tls);
        let (answer, ledger) = crate::capture::test_ledger::counting(|| {
            swept(&paths, None).map_err(|e| e.to_string())
        });
        let answer = answer?;
        assert!(!answer.complete, "two files were read in part: {answer:?}");
        assert_eq!(names(&answer.matches), ["sip-rtp-g711.pcap"], "the call");
        let reasons: Vec<(&str, &str)> = answer
            .unreadable
            .iter()
            .map(|f| (f.filename.as_str(), f.reason.as_str()))
            .collect();
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(
            reasons[0].1.contains("ends before its last packet"),
            "{reasons:?}"
        );
        assert!(
            reasons[1].0 == "tls.pcap" && reasons[1].1.contains("are encrypted"),
            "{reasons:?}"
        );
        assert_eq!(
            (ledger.captured_packets(), ledger.undecodable_frames()),
            (0, 0),
            "a sweep moves no counter of the loaded capture"
        );
        Ok(())
    }

    #[test]
    fn an_opened_file_that_is_no_capture_is_unreadable() -> Result<(), TestError> {
        let (dir, mut paths) = spool()?;
        let junk = dir.path().join("junk.pcap");
        std::fs::write(&junk, b"not a capture").map_err(|e| format!("write: {e:?}"))?;
        paths.push(junk);
        let opened = crate::capture::file::open_set_up_front(&paths);
        let answer = swept(&paths, Some(&opened))?;
        assert_eq!(
            answer.unreadable.len(),
            1,
            "the file that is no capture is reported, and the sweep goes on"
        );
        assert_eq!(names(&answer.matches), ["sip-rtp-g711.pcap"], "the call");
        Ok(())
    }

    #[test]
    fn an_opened_archive_is_swept_through_its_descriptor() -> Result<(), TestError> {
        use crate::capture::archive::tar::testutil::{Spec, build};
        let (dir, paths) = spool()?;
        let capture = std::fs::read(&paths[0]).map_err(|e| format!("read: {e:?}"))?;
        let archive = dir.path().join("set.tar");
        std::fs::write(&archive, build(&[Spec::file("in/a.pcap", &capture)]))
            .map_err(|e| format!("write: {e:?}"))?;
        let candidates = [archive.clone()];
        let opened = crate::capture::file::open_set_up_front(&candidates);
        std::fs::remove_file(&archive).map_err(|e| format!("remove: {e:?}"))?;
        let answer = swept(&candidates, Some(&opened))?;
        assert!(
            answer.unreadable.is_empty(),
            "the archive was walked through its descriptor: {:?}",
            answer.unreadable.first().map(|u| u.reason.as_str())
        );
        assert_eq!(
            names(&answer.matches),
            ["set.tar"],
            "the call in its member was found"
        );
        Ok(())
    }

    #[test]
    fn a_candidate_past_the_opened_list_is_read_by_its_path() -> Result<(), TestError> {
        let (_dir, paths) = spool()?;
        // One descriptor for two candidates: the second has none.
        let opened = crate::capture::file::open_set_up_front(&paths[1..]);
        let answer = swept(&[paths[1].clone(), paths[0].clone()], Some(&opened))?;
        assert_eq!(answer.files_examined, 2, "both were read");
        assert_eq!(names(&answer.matches), ["sip-rtp-g711.pcap"], "the call");
        Ok(())
    }
}
