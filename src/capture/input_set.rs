// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Resolve `-I` arguments into an ordered list of capture files.
//!
//! `-I` accepts a file, a directory, or a glob, and may be repeated. This
//! module turns whatever was given into the exact sequence of files to read.
//!
//! # Ordering is the hard part
//!
//! Files are ordered by their **first packet's timestamp**, never by name.
//!
//! That is not fussiness about tidy output. `tcpdump -C 100 -W 10` writes a
//! ring buffer — `tg.pcap0` through `tg.pcap9` — and then *wraps*, overwriting
//! the oldest file in place. A real captured set measured while writing this
//! ran `tg.pcap7`, `tg.pcap8`, `tg.pcap9`, `tg.pcap0` … `tg.pcap6` in time
//! order: the numeric suffix says where tcpdump was in its cycle, not when the
//! packets arrived.
//!
//! So neither lexicographic nor natural-numeric filename order reconstructs
//! that capture, and replaying it by name feeds sipnab thirty-five seconds of
//! traffic before the thirty-four seconds preceding it. Every timing
//! derivation assumes monotonic timestamps — post-dial delay, setup time,
//! retransmission detection, and the RFC 3261 Timer B/C/H bounds in the
//! signaling diagnosis — so a mis-ordered set does not merely look odd, it
//! produces confident wrong findings.
//!
//! # Identifying a capture file
//!
//! By **opening it**, not by its extension. Two reasons, both from real files:
//!
//! - `tg.pcap0` has the extension `pcap0`. So do the other nine. An extension
//!   allowlist misses every file tcpdump's ring buffer produces.
//! - `SIP_CALL_RTP_G711` has no extension at all and is a perfectly good pcap.
//!
//! Since the first packet has to be read anyway to order the set, the open
//! doubles as the test, and it accepts exactly what libpcap accepts rather
//! than what this module remembered to list.
//!
//! # Named files fail; discovered files are skipped
//!
//! A file named directly on the command line that cannot be read is an error:
//! the operator asked for that file. A file *discovered* by expanding a
//! directory or glob is skipped with a warning, because directories contain
//! other things — a README, a NetMon capture libpcap cannot open, a partial
//! file still being written. Aborting a 900 MB analysis over one stray file in
//! the directory would be the wrong call, and silently ignoring an explicitly
//! named one would be worse.
//!
//! "With a warning" is load-bearing and applies to every way a candidate can
//! disappear, not just to a file that fails to open: a directory entry that
//! cannot be read, a glob match that cannot be stat'd, and a symlink with no
//! target are each named in a `Skipping ...` line. A file that vanishes from
//! the set silently is indistinguishable from traffic that was never captured.
//!
//! # The numbers have to reconcile
//!
//! Naming each dropped candidate is not the whole of it, because the two
//! commonest drops have no line to give. A subdirectory the walk declined to
//! enter cannot warn on every `archive/` in every capture directory without
//! becoming noise, and an entry that is simply not a file used to leave through
//! a branch that said nothing at all.
//!
//! So resolution also **counts** every way a candidate left the set and reports
//! the totals beside the set it returned. The case that forced it: `-I` at a
//! real capture directory holding 15 files beside three subdirectories holding
//! 122 more printed `Reading 15 capture files in timestamp order` — a line
//! byte-identical to the one a directory of exactly 15 captures produces.
//! Recursion stays opt-in, which is the right default; what changed is that the
//! run now says what the default cost. This is the shape `--portrange` already
//! uses: print the loss beside the total it reduced, so the two numbers add up.
//!
//! # `--input-name` and the shape of `-I`
//!
//! The pattern filters every **discovered** path — from a directory walk and
//! from a glob alike. Against a file named directly it is a contradiction with
//! no silent resolution available (dropping the file loses a capture the
//! operator named; ignoring the pattern leaves them believing they filtered),
//! so that combination is refused with an error.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::{Path, PathBuf};

/// How to expand a `-I` argument that names a directory.
#[derive(Debug, Clone, Default)]
pub struct ResolveOptions {
    /// Descend into subdirectories. Off by default.
    ///
    /// Both defaults are wrong for somebody, so this picks the one whose
    /// failure is loud. Recursing by default can silently pull in an
    /// `archive/` or `old/` subdirectory and analyze several times the traffic
    /// the operator pointed at, and nothing in the output would say so.
    /// Refusing to recurse produces an obviously short answer instead.
    pub recursive: bool,
    /// Filename pattern applied to directory contents, e.g. `tg.pcap[0-4]`.
    ///
    /// Matched against the file name alone, so it behaves the same at every
    /// depth when [`Self::recursive`] is set.
    pub name_glob: Option<String>,
    /// This run cannot unwrap an archive or a compressed capture: the set is
    /// refused with [`UnwrapRefused`] at the first one, before anything is
    /// unpacked.
    pub refuse_unwrap: bool,
}

/// Why a set was refused at an archive or a compressed capture: the run
/// cannot unpack ([`ResolveOptions::refuse_unwrap`]). A type of its own, so
/// the caller that set the option can say why in its own words.
#[derive(Debug)]
pub struct UnwrapRefused {
    /// The file that needed unpacking.
    pub path: PathBuf,
}

impl std::fmt::Display for UnwrapRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot unpack '{}': this run cannot unpack an archive or a compressed capture",
            self.path.display()
        )
    }
}

impl std::error::Error for UnwrapRefused {}

/// One resolved capture file and the timestamp it starts at.
#[derive(Debug, Clone)]
pub struct ResolvedInput {
    /// Path to the capture file.
    ///
    /// For a member of an archive this is the file it was extracted to, which
    /// every reader opens like any other capture. It is never the name the
    /// member goes by: see [`Self::label`].
    pub path: PathBuf,
    /// Epoch seconds of the first packet, used for ordering.
    ///
    /// `None` for a file that opened but holds no packets. Those sort last:
    /// an empty file has no position in a timeline, and putting it first would
    /// let it define the start of the capture window.
    pub first_packet: Option<f64>,
    /// The name a member of an archive goes by — `<archive>/<member>` — or
    /// `None` for a file read where it lies. See [`crate::capture::archive`].
    pub label: Option<std::sync::Arc<str>>,
}

impl ResolvedInput {
    /// The name this input goes by in output: its archive label, or its path.
    #[must_use]
    pub fn name(&self) -> std::borrow::Cow<'_, str> {
        match &self.label {
            Some(label) => std::borrow::Cow::Borrowed(label),
            None => self.path.to_string_lossy(),
        }
    }
}

/// A resolved set that owns whatever it had to extract so it could be read.
///
/// Dropping it deletes the extracted members and stops readers naming them by
/// their labels, so it must outlive every read of [`Self::inputs`].
#[derive(Debug, Default)]
pub struct ResolvedSet {
    /// The files to read, in read order.
    pub inputs: Vec<ResolvedInput>,
    /// Extracted archive members, held for as long as the set is.
    extractions: Vec<crate::capture::archive::KeptExtraction>,
    /// An archive in the set could not be walked to its end, or a member
    /// broke off early, so the set is short of what the archive holds.
    incomplete: bool,
    /// Candidates found and not read: archive members skipped with a reason,
    /// and found files or members libpcap would not open.
    not_read: usize,
    /// Archive members skipped for want of the right password.
    locked: usize,
    /// Archive members decrypted with a password and read.
    decrypted: usize,
    /// Whether an archive in the set uses ZipCrypto, which protects nothing.
    zipcrypto: bool,
}

impl std::ops::Deref for ResolvedSet {
    type Target = [ResolvedInput];

    fn deref(&self) -> &Self::Target {
        &self.inputs
    }
}

impl ResolvedSet {
    /// Found candidates that were not read — each already named in the log
    /// with its reason — for a surface that reports a load in one line.
    #[must_use]
    pub fn members_not_read(&self) -> usize {
        self.not_read
    }

    /// Archive members skipped because no password available opened them.
    #[must_use]
    pub fn members_locked(&self) -> usize {
        self.locked
    }

    /// Archive members decrypted with a password and read.
    #[must_use]
    pub fn members_decrypted(&self) -> usize {
        self.decrypted
    }

    /// Whether an archive in the set uses ZipCrypto.
    #[must_use]
    pub fn uses_zipcrypto(&self) -> bool {
        self.zipcrypto
    }

    /// Whether an archive in the set could not be read to its end, so every
    /// count taken from the set is a floor.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }

    /// The paths to hand a reader, in read order.
    #[must_use]
    pub fn paths(&self) -> Vec<PathBuf> {
        self.inputs.iter().map(|r| r.path.clone()).collect()
    }
}

/// What resolution left out of the set it returned.
///
/// Each field is one way a candidate the operator's `-I` reached can fail to
/// become a file that is read, and each already produces its own line at the
/// moment it happens — except the two that never did: a subdirectory the walk
/// declined to enter, and an entry that is not a file at all.
///
/// Counting them is what makes the per-item lines *reconcile*. `-I /pcaps`
/// over a directory of 15 captures and 3 subdirectories holding 122 more
/// reported "Reading 15 capture files" and nothing else, which is
/// indistinguishable from a directory that holds 15 captures and nothing else.
/// The shape is the one `--portrange` already uses: say what was left out,
/// beside the total it reduced, so the two numbers add up.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ResolveTally {
    /// Subdirectories the walk did not enter because `--recursive` is off.
    not_descended: usize,
    /// Symlinked directories, which are never followed even under
    /// `--recursive` — following them is what risks a loop.
    link_to_dir: usize,
    /// Entries that are not files: a dangling symlink, a fifo, a socket, a
    /// device node, or a glob match that is neither a file nor a directory.
    unusable: usize,
    /// Directory entries and glob matches that could not be read at all,
    /// most often because a component of the path is not readable.
    unreachable: usize,
    /// Discovered files that would not open as a capture.
    unreadable: usize,
    /// Discovered files the `--input-name` pattern rejected.
    filtered_out: usize,
    /// Repeat paths collapsed so the file is read once.
    duplicates: usize,
    /// Archive members not read, each named with its reason as it happened:
    /// empty, not a capture, a link, a format sipnab does not unwrap.
    members_skipped: usize,
    /// Archives the walk could not finish, or members that broke off before
    /// their end. What lay past that point is not in the set.
    archives_cut_short: usize,
    /// Of `members_skipped`, those locked: encrypted, and no password
    /// available opened them.
    members_locked: usize,
    /// Members decrypted with a password and read.
    members_decrypted: usize,
    /// Archives that use ZipCrypto.
    zipcrypto_archives: usize,
}

impl ResolveTally {
    /// Whether anything at all was left out of the returned set.
    ///
    /// Nothing is printed when it is not: a clean run already says how many
    /// files it is about to read, and repeating "and nothing was dropped"
    /// on every run trains the reader to skip the line that matters.
    fn dropped_any(&self) -> bool {
        self.not_descended
            + self.link_to_dir
            + self.unusable
            + self.unreachable
            + self.unreadable
            + self.filtered_out
            + self.duplicates
            + self.members_skipped
            + self.archives_cut_short
            > 0
    }

    /// Whether what was left out is data missing rather than data declined.
    ///
    /// `--input-name` and a path named twice are what the operator asked for.
    /// Everything else — including a subdirectory left out by the *default*
    /// `--recursive` setting, which nobody typed — is capture the run does not
    /// contain and the reader has no other way to learn about.
    fn lossy(&self) -> bool {
        self.not_descended
            + self.link_to_dir
            + self.unusable
            + self.unreachable
            + self.unreadable
            + self.members_skipped
            + self.archives_cut_short
            > 0
    }

    /// The reconciling line: what resolved, and what did not.
    fn summary(&self, resolved: usize, recursive: bool) -> String {
        let descended = if recursive {
            "subdirectory(ies) not descended"
        } else {
            "subdirectory(ies) not descended (pass --recursive to read them)"
        };
        let mut line = format!("-I resolved to {resolved} capture file(s)");
        for (n, what) in [
            (self.not_descended, descended),
            (
                self.link_to_dir,
                "symlinked directory(ies) not followed (name each with its own -I)",
            ),
            (self.unusable, "entry(ies) that are not files"),
            (self.unreachable, "entry(ies) that could not be read"),
            (self.unreadable, "file(s) that are not readable captures"),
            (self.filtered_out, "file(s) excluded by --input-name"),
            (self.duplicates, "repeat path(s) read once"),
            (
                self.members_skipped,
                "archive member(s) not read (each named above with its reason)",
            ),
            (
                self.archives_cut_short,
                "archive(s) or member(s) cut short (each named above)",
            ),
        ] {
            if n > 0 {
                line.push_str(", ");
                line.push_str(&n.to_string());
                line.push(' ');
                line.push_str(what);
            }
        }
        line
    }
}

/// Why `-I` resolved to no file: every file it found was skipped.
///
/// A type of its own, not only a message, so a caller can tell this failure
/// from a path that names nothing or a named file that will not open: a run
/// with `--report` still reports the vCon containers it skipped before it
/// exits with this error.
#[derive(Debug)]
pub struct NoReadableCaptures {
    /// The `-I` arguments, each quoted, comma-separated.
    specs: String,
}

impl std::fmt::Display for NoReadableCaptures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no readable capture files in {}", self.specs)
    }
}

impl std::error::Error for NoReadableCaptures {}

/// Expand and order `-I` arguments into the files to read.
///
/// # Errors
///
/// When a spec names nothing, when an explicitly named file cannot be opened
/// as a capture, when a glob pattern is malformed, or when the whole set
/// resolves to no readable file.
pub fn resolve(specs: &[String], opts: &ResolveOptions) -> Result<Vec<ResolvedInput>> {
    let set = resolve_reporting(specs, opts)?;
    let ResolvedSet {
        inputs,
        extractions,
        incomplete,
        ..
    } = set;
    if incomplete {
        crate::output::run_integrity::record_archives_cut_short();
    }
    // The CLI's `-I` set is read by threads this function never sees end, so
    // what it extracted is held for the life of the run.
    for kept in extractions {
        crate::capture::archive::keep_for_run(kept);
    }
    Ok(inputs)
}

/// [`resolve`], returning a set that owns what it extracted.
///
/// For the readers that open a capture on request — the TUI's file browser,
/// MCP `open_capture`, the REST compare route — which read the whole set and
/// are then done with it, so the extracted members can go when they are.
///
/// # Errors
///
/// As [`resolve`].
pub fn resolve_set(specs: &[String], opts: &ResolveOptions) -> Result<ResolvedSet> {
    resolve_reporting(specs, opts)
}

/// Resolve, and report what resolution left out.
fn resolve_reporting(specs: &[String], opts: &ResolveOptions) -> Result<ResolvedSet> {
    let (resolved, tally) = resolve_counting(specs, opts)?;
    report_resolved(&resolved, &tally, opts.recursive);
    Ok(resolved)
}

/// Say what a resolution dropped, and warn when its files overlap in time.
///
/// Reported here rather than left to the caller, so it reaches the operator
/// for every `-I` path there is without each of them remembering to ask.
fn report_resolved(resolved: &ResolvedSet, tally: &ResolveTally, recursive: bool) {
    if tally.dropped_any() {
        let line = tally.summary(resolved.inputs.len(), recursive);
        if tally.lossy() {
            tracing::warn!("{line}");
        } else {
            tracing::info!("{line}");
        }
    }
    warn_on_overlap(&resolved.inputs);
}

/// [`resolve_set`] of the one file `path`, opened up front as `file`: judged
/// through the descriptor, never by its path.
///
/// # Errors
///
/// As [`resolve_set`].
pub(crate) fn resolve_set_opened(path: &Path, file: std::fs::File) -> Result<ResolvedSet> {
    let named = Candidates {
        specs: vec![path.display().to_string()],
        files: vec![(path.to_path_buf(), true)],
        tally: ResolveTally::default(),
        name_pat: None,
    };
    let (resolved, tally, _) = judge(named, Some(vec![Ok(file)]), false)?;
    report_resolved(&resolved, &tally, false);
    Ok(resolved)
}

/// [`resolve`], plus what it left out.
///
/// Split out so the accounting can be asserted directly instead of through a
/// log line — the same split [`super::file`] makes for its read tally.
///
/// # Errors
///
/// As [`resolve`].
fn resolve_counting(
    specs: &[String],
    opts: &ResolveOptions,
) -> Result<(ResolvedSet, ResolveTally)> {
    let (set, tally, _) = judge(name_candidates(specs, opts)?, None, opts.refuse_unwrap)?;
    Ok((set, tally))
}

/// The files a `-I` set names, before any of them is judged: globs and
/// directories expanded, duplicates dropped. Naming reads directory listings
/// and file types only; no file's content has been read.
#[derive(Debug)]
pub struct Candidates {
    /// The specs, for the error that says none of them held a capture.
    specs: Vec<String>,
    /// Each file, and whether the operator named it.
    files: Vec<(PathBuf, bool)>,
    /// What naming dropped.
    tally: ResolveTally,
    /// `--name`, compiled.
    name_pat: Option<glob::Pattern>,
}

impl Candidates {
    /// How many files the set names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether the set names no file.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The files, in the order they are judged.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.iter().map(|(path, _)| path.as_path())
    }

    /// Open every file now, for a set judged after the process drops
    /// privileges: one descriptor each, and nothing read from any of them.
    /// A file that does not open keeps its error, and the judge reports it.
    #[must_use]
    pub fn open_up_front(self) -> OpenedCandidates {
        let files = self
            .files
            .iter()
            .map(|(path, _)| super::file::open_up_front(path))
            .collect();
        OpenedCandidates { named: self, files }
    }
}

/// [`Candidates`], each opened ([`Candidates::open_up_front`]).
#[derive(Debug)]
pub struct OpenedCandidates {
    /// The files.
    named: Candidates,
    /// One open result per file, in the same order.
    files: Vec<std::io::Result<std::fs::File>>,
}

/// A set resolved from files opened up front ([`resolve_opened`]).
#[derive(Debug)]
pub struct OpenedSet {
    /// The captures, in read order.
    pub inputs: Vec<ResolvedInput>,
    /// The descriptor of each input that is a file the operator's set named,
    /// by its path. A member written out of an archive has none: the process
    /// that judged the archive wrote it, and reads it by path.
    handles: Vec<(PathBuf, std::fs::File)>,
}

impl OpenedSet {
    /// Take the descriptor `path` was opened with, if it has one.
    pub fn take_handle(&mut self, path: &Path) -> Option<std::fs::File> {
        let at = self.handles.iter().position(|(p, _)| p == path)?;
        Some(self.handles.swap_remove(at).1)
    }
}

/// [`resolve`] for a set opened up front: every file is sniffed, unwrapped
/// and probed through its descriptor, never by its path, so it can be judged
/// after a privilege drop that the path would not survive.
///
/// # Errors
///
/// As [`resolve`]. A named file that did not open fails the set with the
/// error its open gave.
///
/// # Side effects
///
/// As [`resolve`]: logs what was dropped, and holds what it extracted for
/// the life of the run.
pub fn resolve_opened(opened: OpenedCandidates, opts: &ResolveOptions) -> Result<OpenedSet> {
    NamedSet::Opened(opened).resolve(opts)
}

/// A `-I` set named and not yet judged: what `app::bootstrap::plan` leaves
/// for the run to judge once it has confined itself.
///
/// Opened up front when the run judges it after a privilege drop or a
/// chroot, so every file the operator named is still reached; named only
/// otherwise, so a set of any size stays within the open-file limit.
#[derive(Debug)]
pub enum NamedSet {
    /// Judged by path.
    ByPath(Candidates),
    /// Opened up front, and judged through those descriptors.
    Opened(OpenedCandidates),
}

impl NamedSet {
    /// The set `named`, opened now when `open_now`.
    #[must_use]
    pub fn new(named: Candidates, open_now: bool) -> Self {
        if open_now {
            Self::Opened(named.open_up_front())
        } else {
            Self::ByPath(named)
        }
    }

    /// The names, before any file is judged.
    fn candidates(&self) -> &Candidates {
        match self {
            Self::ByPath(named) => named,
            Self::Opened(opened) => &opened.named,
        }
    }

    /// How many files the set names.
    #[must_use]
    pub fn len(&self) -> usize {
        self.candidates().len()
    }

    /// Whether the set names no file.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.candidates().is_empty()
    }

    /// Whether the set was opened up front.
    #[must_use]
    pub fn is_opened(&self) -> bool {
        matches!(self, Self::Opened(_))
    }

    /// The named files, in the order they are judged.
    #[must_use]
    pub fn paths(&self) -> Vec<PathBuf> {
        self.candidates().paths().map(Path::to_path_buf).collect()
    }

    /// Judge the set: sniff, unwrap and probe each file, by path or through
    /// its descriptor, and order the captures by first packet.
    ///
    /// # Errors
    ///
    /// As [`resolve`]. A named file that did not open fails the set with the
    /// error its open gave.
    ///
    /// # Side effects
    ///
    /// As [`resolve`]: logs what was dropped, and holds what it extracted for
    /// the life of the run.
    pub fn resolve(self, opts: &ResolveOptions) -> Result<OpenedSet> {
        let refusal = opts.refuse_unwrap;
        let (set, tally, handles) = match self {
            Self::ByPath(named) => judge(named, None, refusal)?,
            Self::Opened(OpenedCandidates { named, files }) => judge(named, Some(files), refusal)?,
        };
        report_resolved(&set, &tally, opts.recursive);
        let ResolvedSet {
            inputs,
            extractions,
            incomplete,
            ..
        } = set;
        if incomplete {
            crate::output::run_integrity::record_archives_cut_short();
        }
        for kept in extractions {
            crate::capture::archive::keep_for_run(kept);
        }
        Ok(OpenedSet { inputs, handles })
    }
}

impl OpenedSet {
    /// The paths to read, in read order.
    #[must_use]
    pub fn paths(&self) -> Vec<PathBuf> {
        self.inputs.iter().map(|r| r.path.clone()).collect()
    }

    /// The set as its reader takes it: the paths in read order and, for a
    /// set read after a drop or a chroot (`up_front`), one open result per
    /// path. A named file gets the descriptor it was judged through; a member
    /// the judge wrote out is opened now, by the process that wrote it.
    #[must_use]
    pub fn into_reading(
        mut self,
        up_front: bool,
    ) -> (Vec<PathBuf>, Option<Vec<std::io::Result<std::fs::File>>>) {
        let paths = self.paths();
        if !up_front {
            return (paths, None);
        }
        let files = paths
            .iter()
            .map(|path| match self.take_handle(path) {
                Some(file) => Ok(file),
                None => super::file::open_up_front(path),
            })
            .collect();
        (paths, Some(files))
    }
}

/// Name the files `specs` hold: the first half of [`resolve`].
///
/// # Errors
///
/// No spec was given, `--name` is not a pattern, or a spec names nothing.
pub fn name_candidates(specs: &[String], opts: &ResolveOptions) -> Result<Candidates> {
    if specs.is_empty() {
        bail!("no capture input given");
    }
    let mut tally = ResolveTally::default();

    // Compiled once, and here rather than inside the directory walk, so a
    // malformed pattern fails the run whatever shape the -I argument has
    // instead of only when a directory happens to be expanded.
    let name_pat = opts
        .name_glob
        .as_deref()
        .map(|g| glob::Pattern::new(g).with_context(|| format!("bad filename pattern '{g}'")))
        .transpose()?;

    // (path, explicitly named). Named files must fail loudly; discovered ones
    // are skipped. A path reached both ways counts as named — the stricter
    // treatment is the one the operator asked for.
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();
    // Canonical path -> index into `candidates`, so the upgrade to "explicitly
    // named" is looked up by the SAME key the dedup uses. Searching
    // `candidates` by raw `PathBuf` missed whenever a file was reached under
    // two spellings — `-I dir` yielding `dir/a.pcap` and `-I dir/./a.pcap` —
    // and the file the operator named was then skipped with a warning rather
    // than failing the run, the exact inversion of the contract above.
    let mut seen: BTreeMap<PathBuf, usize> = BTreeMap::new();

    for spec in specs {
        let found = expand_one(spec, opts, name_pat.as_ref(), &mut tally)?;
        for (path, explicit) in found {
            let key = path.canonicalize().unwrap_or_else(|_| path.clone());
            match seen.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(candidates.len());
                    candidates.push((path, explicit));
                }
                Entry::Occupied(slot) => {
                    tally.duplicates += 1;
                    if explicit {
                        candidates[*slot.get()].1 = true;
                    }
                }
            }
        }
    }

    Ok(Candidates {
        specs: specs.to_vec(),
        files: candidates,
        tally,
        name_pat,
    })
}

/// The descriptor of each resolved input that had one, by its path.
type Handles = Vec<(PathBuf, std::fs::File)>;

/// How the judge reaches one candidate.
enum Reach {
    /// By its path: the set was not opened up front.
    ByPath,
    /// Through the descriptor it was opened up front with.
    Opened(std::fs::File),
    /// Not at all: it did not open, and nobody named it.
    Skipped,
}

/// How the judge reaches the candidate `path`, from what its open up front
/// gave (`None` for a set read by path). A file that did not open is a file
/// that cannot be read: a named one fails the set, a found one is skipped
/// and counted.
///
/// # Errors
///
/// A file named with `-I` did not open.
fn reach(
    opened: Option<std::io::Result<std::fs::File>>,
    path: &Path,
    explicit: bool,
    tally: &mut ResolveTally,
) -> Result<Reach> {
    match opened {
        None => Ok(Reach::ByPath),
        Some(Ok(file)) => Ok(Reach::Opened(file)),
        Some(Err(e)) if explicit => {
            bail!(
                "cannot read capture '{}' named with -I: {e}",
                path.display()
            );
        }
        Some(Err(e)) => {
            tally.unreadable += 1;
            tracing::warn!("Skipping '{}': cannot open it ({e})", path.display());
            Ok(Reach::Skipped)
        }
    }
}

/// Judge each candidate: sniff it, unwrap it, probe its first packet. The
/// second half of [`resolve`], and the one rule for a set read by path
/// (`opened` is `None`) and a set opened up front.
///
/// # Returns
///
/// The set, what was dropped, and the descriptor of every resolved input
/// that had one.
fn judge(
    named: Candidates,
    opened: Option<Vec<std::io::Result<std::fs::File>>>,
    refuse_unwrap: bool,
) -> Result<(ResolvedSet, ResolveTally, Handles)> {
    let Candidates {
        specs,
        files: candidates,
        mut tally,
        name_pat,
    } = named;
    let mut opened = opened.map(Vec::into_iter);
    let mut handles: Handles = Vec::new();
    let mut resolved: Vec<ResolvedInput> = Vec::new();
    let mut extractions: Vec<crate::capture::archive::KeptExtraction> = Vec::new();
    for (path, explicit) in candidates {
        let next = opened.as_mut().and_then(Iterator::next);
        let file = match reach(next, &path, explicit, &mut tally)? {
            Reach::ByPath => None,
            Reach::Opened(file) => Some(file),
            Reach::Skipped => continue,
        };
        let member = super::file::Member::of(&path, file.as_ref());
        // A wrapper — gzip, tar, or both — is unwrapped here, before libpcap
        // is asked, and its captures join the set like files found in a
        // directory. See `crate::capture::archive`. A gzip format vCon is
        // not a wrapper: the vCon reader inflates it.
        let format = if member.is_container() {
            Ok(None)
        } else {
            member.container_format()
        };
        match format {
            Ok(Some(f)) if crate::capture::archive::unwraps(f) => {
                // Refused before the walker reads past the magic bytes or
                // creates its directory: an archive found in a directory as
                // well, which would otherwise be skipped with a warning.
                if refuse_unwrap {
                    return Err(UnwrapRefused { path }.into());
                }
                expand_archive(
                    member,
                    explicit,
                    name_pat.as_ref(),
                    &mut tally,
                    &mut resolved,
                    &mut extractions,
                )?;
                continue;
            }
            Ok(Some(other)) => {
                let why = crate::capture::archive::SkipReason::Unsupported(other);
                if explicit {
                    bail!(
                        "cannot read capture '{}' named with -I: {why}",
                        path.display()
                    );
                }
                tally.unreadable += 1;
                tracing::warn!("Skipping '{}': {why}", path.display());
                continue;
            }
            // A capture, or something libpcap will judge: the path below.
            Ok(None) | Err(_) => {}
        }
        let probed = first_packet_time_of(member);
        match probed {
            Ok(first_packet) => {
                handles.extend(file.map(|file| (path.clone(), file)));
                resolved.push(ResolvedInput {
                    path,
                    first_packet,
                    label: None,
                });
            }
            Err(e) if explicit => {
                return Err(e).with_context(|| {
                    format!("cannot read capture '{}' named with -I", path.display())
                });
            }
            Err(e) => {
                tally.unreadable += 1;
                tracing::warn!(
                    "Skipping '{}': not a readable capture ({e:#})",
                    path.display()
                );
                // A container file the reader refused is a skipped row of the
                // vCon container report, with the reason the line above gives.
                #[cfg(feature = "vcon")]
                if let Some(refused) = e.downcast_ref::<super::vcon_input::Refused>() {
                    super::vcon_input::record_skipped(refused.skip.clone());
                }
            }
        }
    }

    if resolved.is_empty() {
        return Err(NoReadableCaptures {
            specs: specs
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", "),
        }
        .into());
    }

    // Chronological, with the path as a tie-break so a set of files sharing a
    // first-packet timestamp still resolves to one deterministic order rather
    // than whatever the directory happened to yield.
    crate::sort::sort_by_dyn(&mut resolved, &mut |a, b| {
        match (a.first_packet, b.first_packet) {
            (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| a.name().cmp(&b.name()))
    });

    Ok((
        ResolvedSet {
            inputs: resolved,
            extractions,
            incomplete: tally.archives_cut_short > 0,
            locked: tally.members_locked,
            decrypted: tally.members_decrypted,
            zipcrypto: tally.zipcrypto_archives > 0,
            not_read: tally.members_skipped + tally.unreadable,
        },
        tally,
        handles,
    ))
}

/// Unwrap one archive (or compressed capture) into the set.
///
/// Every capture inside joins `resolved`, labeled `<archive>/<member>`; every
/// member that is not one is named with its reason and counted. An archive is
/// treated like a directory: its members are *found*, not named, so one that
/// will not open is skipped with a warning rather than failing the run.
///
/// # Errors
///
/// Only when an archive named directly cannot be opened at all.
fn expand_archive(
    member: super::file::Member<'_>,
    explicit: bool,
    name_pat: Option<&glob::Pattern>,
    tally: &mut ResolveTally,
    resolved: &mut Vec<ResolvedInput>,
    extractions: &mut Vec<crate::capture::archive::KeptExtraction>,
) -> Result<()> {
    use crate::capture::archive;

    let path = member.path;
    let keep = |name: &str| name_pat.is_none_or(|p| p.matches(name));
    let limits = archive::Limits::for_run();
    let expanded = match member.up_front {
        Some(file) => super::file::rewound(file)
            .and_then(|file| archive::expand_opened_filtered(file, path, &limits, Some(&keep))),
        None => archive::expand_filtered(path, &limits, Some(&keep)),
    };
    let mut exp = match expanded {
        Ok(exp) => exp,
        Err(e) if explicit => {
            return Err(e).with_context(|| {
                format!("cannot read capture '{}' named with -I", path.display())
            });
        }
        Err(e) => {
            tally.unreadable += 1;
            tracing::warn!("Skipping '{}': cannot unpack it ({e})", path.display());
            return Ok(());
        }
    };
    tally.note_members_not_unpacked(path, exp.filtered, &exp.skipped, &exp.stops);

    let mut labels = Vec::with_capacity(exp.members.len());
    let read = admit_members(&exp.members, tally, resolved, &mut labels);

    tracing::info!(
        "'{}' unpacked ({}): {read} capture(s) to read, {} member(s) not read, \
         {} directory entr(ies)",
        path.display(),
        archive_layers(&exp.members),
        exp.skipped.len() + exp.members.len() - read,
        exp.directories
    );
    // An archive the operator NAMED, of which nothing could be read, fails
    // the run the way an unreadable named file does, naming each member's
    // reason. An archive found in a directory stays a warning, as a stray
    // file there would.
    if explicit && read == 0 {
        bail!(
            "cannot read capture '{}' named with -I: no readable capture in it ({})",
            path.display(),
            unread_reasons(&exp)
        );
    }
    let decrypted = tally.note_encryption(&exp.members, &exp.skipped);
    if let Some(dir) = exp.take_dir() {
        extractions.push(archive::KeptExtraction::new(dir, labels).with_decrypted(decrypted));
    }
    Ok(())
}

impl ResolveTally {
    /// Count, and name, what an archive held that was not unpacked: members
    /// the name filter left out, members skipped with a reason, and the
    /// points where the archive stopped short.
    fn note_members_not_unpacked(
        &mut self,
        path: &Path,
        filtered: usize,
        skipped_members: &[crate::capture::archive::Skipped],
        stops: &[crate::capture::archive::Stop],
    ) {
        self.filtered_out += filtered;
        for skipped in skipped_members {
            self.members_skipped += 1;
            if skipped.reason.is_locked() {
                self.members_locked += 1;
            }
            tracing::warn!("Skipping '{}': {}", skipped.label, skipped.reason);
        }
        for stop in stops {
            self.archives_cut_short += 1;
            tracing::warn!("'{}': {stop}", path.display());
        }
    }

    /// Count the unpacked members that were decrypted, and the archive when
    /// any of its entries used ZipCrypto. Returns the decrypted members' paths.
    fn note_encryption(
        &mut self,
        members: &[crate::capture::archive::Member],
        skipped: &[crate::capture::archive::Skipped],
    ) -> Vec<PathBuf> {
        use crate::capture::archive::Encryption;
        let decrypted: Vec<PathBuf> = members
            .iter()
            .filter(|m| m.encryption != Encryption::None)
            .map(|m| m.path.clone())
            .collect();
        self.members_decrypted += decrypted.len();
        if members
            .iter()
            .map(|m| m.encryption)
            .chain(skipped.iter().map(|s| s.encryption))
            .any(|e| e == Encryption::ZipCrypto)
        {
            self.zipcrypto_archives += 1;
        }
        decrypted
    }
}

/// Add every unpacked member that reads as a capture to `resolved`, and its
/// path and label to `labels`; count and name the rest. Returns how many were
/// added.
fn admit_members(
    members: &[crate::capture::archive::Member],
    tally: &mut ResolveTally,
    resolved: &mut Vec<ResolvedInput>,
    labels: &mut Vec<(PathBuf, String)>,
) -> usize {
    let mut read = 0usize;
    for member in members {
        if let Some(why) = &member.cut_short {
            tally.archives_cut_short += 1;
            tracing::warn!(
                "'{}' ends before its archive says it should ({why}); the packets \
                 before that point are read",
                member.label
            );
        }
        match first_packet_time(&member.path) {
            Ok(first_packet) => {
                read += 1;
                resolved.push(ResolvedInput {
                    path: member.path.clone(),
                    first_packet,
                    label: Some(std::sync::Arc::from(member.label.as_str())),
                });
                labels.push((member.path.clone(), member.label.clone()));
            }
            Err(e) => {
                tally.unreadable += 1;
                tracing::warn!(
                    "Skipping '{}': not a readable capture ({e:#})",
                    member.label
                );
            }
        }
    }
    read
}

/// The layers the first member was unpacked through, outermost first, as
/// `a > b`; empty for an archive with no members.
fn archive_layers(members: &[crate::capture::archive::Member]) -> String {
    members
        .first()
        .map(|m| {
            m.layers
                .iter()
                .map(|l| l.name())
                .collect::<Vec<_>>()
                .join(" > ")
        })
        .unwrap_or_default()
}

/// Each unread member of `exp` and its reason, in the shared vocabulary, for
/// a message that fails a run. At most ten are listed.
fn unread_reasons(exp: &crate::capture::archive::Expansion) -> String {
    const SHOWN: usize = 10;
    let mut parts: Vec<String> = exp
        .skipped
        .iter()
        .map(|s| format!("{}: {}", s.label, s.reason.code()))
        .collect();
    parts.extend(
        exp.members
            .iter()
            .map(|m| format!("{}: not a readable capture", m.label)),
    );
    parts.extend(exp.stops.iter().map(ToString::to_string));
    if parts.is_empty() {
        return "it holds no members".to_string();
    }
    let more = parts.len().saturating_sub(SHOWN);
    parts.truncate(SHOWN);
    let mut out = parts.join("; ");
    if more > 0 {
        out.push_str(&format!("; and {more} more, each named above"));
    }
    out
}

/// Expand one `-I` argument. Returns `(path, explicitly_named)` pairs.
fn expand_one(
    spec: &str,
    opts: &ResolveOptions,
    name_pat: Option<&glob::Pattern>,
    tally: &mut ResolveTally,
) -> Result<Vec<(PathBuf, bool)>> {
    // A glob is identified by its metacharacters. Checked before the
    // filesystem, because a path containing them may also happen to exist.
    if spec.contains('*') || spec.contains('?') || spec.contains('[') {
        return expand_glob(spec, opts, name_pat, tally);
    }

    let path = PathBuf::from(spec);
    if path.is_dir() {
        return expand_dir(&path, opts, name_pat, tally);
    }
    if path.exists() {
        // A pipe, a FIFO or a device cannot be read twice, and opening or
        // reading one can wait forever: refused before either.
        if let Some(why) = crate::capture::file::not_a_file(&path) {
            bail!("'{spec}' {why}");
        }
        // A directly named file is not filtered — see the module docs. Saying
        // so is the point: applying the pattern would drop a capture the
        // operator named, and ignoring it would leave them believing they had
        // filtered something.
        if let Some(pat) = name_pat
            && !name_matches(pat, &path)
            && !crate::capture::archive::holds_members(&path)
        {
            bail!(
                "-I '{spec}' names a file directly, which --input-name '{pat}' does not \
                 match; --input-name filters only files found in a directory or by a \
                 glob. Drop one of the two."
            );
        }
        return Ok(vec![(path, true)]);
    }
    bail!("'{spec}' does not exist")
}

/// Expand a glob `-I` argument into the files it matches, directly or
/// through the directories it matches.
fn expand_glob(
    spec: &str,
    opts: &ResolveOptions,
    name_pat: Option<&glob::Pattern>,
    tally: &mut ResolveTally,
) -> Result<Vec<(PathBuf, bool)>> {
    let mut out = Vec::new();
    for entry in glob::glob(spec).with_context(|| format!("bad glob pattern '{spec}'"))? {
        // A glob match that cannot be stat'd — most often a component of
        // its own path is not readable. Dropping it left the operator with
        // a short set and no reason for it.
        match entry {
            Ok(path) => take_glob_match(spec, path, opts, name_pat, tally, &mut out),
            Err(e) => {
                tally.unreachable += 1;
                tracing::warn!(
                    "Skipping '{}' matched by '{spec}': {}",
                    e.path().display(),
                    e.error()
                );
            }
        }
    }
    if out.is_empty() {
        match opts.name_glob.as_deref() {
            Some(g) => bail!("glob '{spec}' matched no files named '{g}'"),
            None => bail!("glob '{spec}' matched no files"),
        }
    }
    Ok(out)
}

/// Add what one path a glob matched contributes to `out`: the files of a
/// directory, or a file the name filter accepts. Anything else is counted.
fn take_glob_match(
    spec: &str,
    path: PathBuf,
    opts: &ResolveOptions,
    name_pat: Option<&glob::Pattern>,
    tally: &mut ResolveTally,
    out: &mut Vec<(PathBuf, bool)>,
) {
    // A glob over a tree of per-host subdirectories matches the
    // DIRECTORIES: `-I '/caps/*'` used to keep only `path.is_file()`
    // and so resolved to nothing while saying nothing. The directory
    // was discovered rather than named, so one that yields no capture
    // is a warning and not the end of the run.
    if path.is_dir() {
        match expand_dir(&path, opts, name_pat, tally) {
            Ok(found) => out.extend(found),
            Err(e) => {
                tally.unreachable += 1;
                tracing::warn!(
                    "Skipping directory '{}' matched by '{spec}': {e:#}",
                    path.display()
                );
            }
        }
        return;
    }
    if !path.is_file() {
        tally.unusable += 1;
        tracing::warn!(
            "Skipping '{}' matched by '{spec}': not a file or a directory",
            path.display()
        );
        return;
    }
    if let Some(pat) = name_pat
        && !name_matches(pat, &path)
    {
        tally.filtered_out += 1;
        return;
    }
    out.push((path, false));
}

/// Whether a discovered path satisfies the `--input-name` pattern.
///
/// Matched against the file name alone, so it behaves the same at every depth
/// of a recursive walk and for every shape of `-I`.
fn name_matches(pat: &glob::Pattern, path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| pat.matches(&n.to_string_lossy()))
}

/// List the files in a directory, honoring recursion and the name glob.
fn expand_dir(
    dir: &Path,
    opts: &ResolveOptions,
    name_pat: Option<&glob::Pattern>,
    tally: &mut ResolveTally,
) -> Result<Vec<(PathBuf, bool)>> {
    // What this directory alone left out, so a directory that resolves to
    // nothing can say whether the captures are one level further down.
    let skipped_before = tally.not_descended;
    // walkdir rather than a hand-rolled read_dir recursion: it carries the
    // symlink-loop protection, which a directory of captures can genuinely
    // hit when someone symlinks `latest -> .`.
    let mut walker = walkdir::WalkDir::new(dir)
        .max_depth(if opts.recursive { usize::MAX } else { 1 })
        .follow_links(false)
        .into_iter();

    let mut out = Vec::new();
    while let Some(entry) = walker.next() {
        // An unreadable subdirectory yields an error here, not fewer files.
        // Discarding it produced a short set with nothing to explain it.
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                tally.unreachable += 1;
                let at = e.path().unwrap_or(dir).display().to_string();
                // walkdir 3 displays only "<path>: i/o error for operation";
                // the reason the reader can act on, such as "Permission
                // denied", is the io::Error it wraps.
                let why = e
                    .io_error()
                    .map_or_else(|| e.to_string(), ToString::to_string);
                tracing::warn!("Skipping '{at}': cannot read directory entry ({why})");
                continue;
            }
        };

        // Classify by the TARGET, not by the link. `follow_links(false)` is
        // kept — it is the loop protection above — but it makes walkdir report
        // a symlink's OWN type, so `entry.file_type().is_file()` is false for a
        // symlinked capture and it vanished from the set. Capture directories
        // commonly symlink to storage. `fs::metadata` follows, as
        // `Path::is_file` does in the glob branch.
        let path = entry.path();
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => {}
            // walkdir reaches an entry through its parent's descriptor; the
            // capture is opened by its path. When that path cannot be used —
            // longer than PATH_MAX, or in a directory that may be listed but
            // not searched — the entry is unreachable, not "not a file", and
            // a directory is not walked further: every entry under it has the
            // same unusable path.
            Err(e) if !entry.path_is_symlink() => {
                tally.unreachable += 1;
                tracing::warn!(
                    "Skipping '{}': cannot reach it by its path ({e})",
                    path.display()
                );
                if entry.file_type().is_dir() {
                    walker.skip_current_dir();
                }
                continue;
            }
            // A directory, a fifo or a device node; or a link with no
            // target, or in a loop of links: `report_unusable_entry` names it.
            _ => {
                report_unusable_entry(&entry, opts, tally);
                continue;
            }
        }
        if let Some(pat) = name_pat
            && !name_matches(pat, path)
        {
            tally.filtered_out += 1;
            continue;
        }
        out.push((path.to_path_buf(), false));
    }

    if out.is_empty() {
        // A directory of nothing but subdirectories is the shape a per-host or
        // per-day capture tree takes, and "no files in '/pcaps'" read as "that
        // directory is empty" when 122 captures sat one level down.
        let buried = tally.not_descended - skipped_before;
        let deeper = if buried > 0 {
            format!(
                " ({buried} subdirectory(ies) were not descended; pass --recursive to read them)"
            )
        } else {
            String::new()
        };
        match opts.name_glob.as_deref() {
            Some(g) => bail!(
                "no files matching --input-name '{g}' in '{}'{deeper}",
                dir.display()
            ),
            None => bail!("no files in '{}'{deeper}", dir.display()),
        }
    }
    Ok(out)
}

/// Account for a walked entry that is not a file, and name it when naming it
/// helps.
///
/// Three outcomes, and the difference between them is what the reader can act
/// on. A subdirectory the walk declined to enter gets no line of its own — a
/// per-line warning for every `archive/` in every capture directory is noise —
/// but it is COUNTED, because "15 files" beside a directory holding 137 is the
/// silence this module exists to remove. A symlinked directory under
/// `--recursive` gets a line, because the operator asked to recurse and this is
/// the one directory that will not be. Everything else — a dangling symlink, a
/// fifo, a socket, a device node — is named, because something shaped like part
/// of the capture set contributed nothing to it.
fn report_unusable_entry(
    entry: &walkdir::DirEntry,
    opts: &ResolveOptions,
    tally: &mut ResolveTally,
) {
    // Depth 0 is the directory `-I` named. It is the walk, not a member of it.
    if entry.depth() == 0 {
        return;
    }
    let path = entry.path();
    if path.is_dir() {
        note_undescended_dir(entry, opts, tally);
        return;
    }
    tally.unusable += 1;
    if entry.path_is_symlink() && !path.exists() {
        tracing::warn!("Skipping '{}': symlink with no target", path.display());
    } else {
        tracing::warn!(
            "Skipping '{}': not a file (a fifo, socket or device node cannot \
             hold a capture)",
            path.display()
        );
    }
}

/// Account for a walked subdirectory, which the walk does not enter as a
/// file: counted when `--recursive` is off, named when it is a symlink the
/// recursive walk will not follow.
fn note_undescended_dir(
    entry: &walkdir::DirEntry,
    opts: &ResolveOptions,
    tally: &mut ResolveTally,
) {
    if !opts.recursive {
        tally.not_descended += 1;
    } else if entry.path_is_symlink() {
        tally.link_to_dir += 1;
        tracing::warn!(
            "Skipping '{}': symlinked directory, not descended (following it \
             risks a loop); name it with its own -I to read it",
            entry.path().display()
        );
    }
}

/// Epoch seconds of the first packet, or `None` for a capture with no packets.
///
/// Doubles as the "is this a capture file" test — see the module docs. Uses
/// the same opener as the read path, so gzip members are handled identically
/// and a mixed compressed/uncompressed set needs no special case here.
pub(crate) fn first_packet_time(path: &Path) -> Result<Option<f64>> {
    first_packet_time_of(super::file::Member::by_path(path))
}

/// [`first_packet_time`] of `file`, which the caller opened for `path`;
/// `path` names it and is not opened again.
#[cfg(feature = "mcp")]
pub(crate) fn first_packet_time_opened(path: &Path, file: &std::fs::File) -> Result<Option<f64>> {
    first_packet_time_of(super::file::Member::opened(path, file))
}

/// [`first_packet_time`] of a member read by its path or, when it was opened
/// up front, through its descriptor and never by its path.
fn first_packet_time_of(member: super::file::Member<'_>) -> Result<Option<f64>> {
    let path = member.path;
    // A stored vCon container is read, validated and timed by its earliest
    // message, so a directory of them sorts like a directory of captures and
    // an invalid one is refused here with the schema's reasons. See
    // `crate::capture::vcon_input`.
    if member.is_container() {
        return match member.up_front {
            Some(_) => container_first_message_of(member.read_container()?),
            None => container_first_message(path),
        };
    }
    // A merged pcapng must be recognized BEFORE libpcap touches it. libpcap
    // opens such a file happily and fails on the first packet that names a
    // second interface, so there is no open-time error to catch -- and this
    // gate has to agree with the read path, or an explicitly named merged
    // capture is rejected here and never reaches the reader that can open it.
    if member.is_merged() {
        let mut merged = member.open_merged()?;
        return Ok(merged.next_frame().map(|f| {
            #[allow(clippy::cast_precision_loss)]
            {
                f.ts.timestamp() as f64 + f64::from(f.ts.timestamp_subsec_micros()) / 1e6
            }
        }));
    }
    let (mut cap, _gz_guard) = member.open_for_libpcap()?;
    match cap.next_packet() {
        Ok(pkt) => {
            let ts = pkt.header.ts;
            #[allow(clippy::cast_precision_loss)]
            Ok(Some(ts.tv_sec as f64 + ts.tv_usec as f64 / 1_000_000.0))
        }
        // A capture that opens but yields nothing is legitimate — a rotated
        // file that never received a packet. It is not an error.
        Err(pcap::Error::NoMorePackets) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Epoch seconds of a stored vCon container's earliest message, or `None` for
/// a valid container that stores none.
///
/// # Errors
///
/// The container is unreadable or invalid, or this build cannot read one.
fn container_first_message(path: &Path) -> Result<Option<f64>> {
    #[cfg(feature = "vcon")]
    {
        // The refusal keeps its type, and carries the skipped row of the vCon
        // container report from this one read; its text is the reader's.
        let rebuilt =
            super::vcon_input::read_file_reporting(path).map_err(|r| anyhow::Error::new(*r))?;
        container_first_message_of(rebuilt)
    }
    #[cfg(not(feature = "vcon"))]
    {
        let rebuilt = super::vcon_input::read_file(path).map_err(anyhow::Error::new)?;
        container_first_message_of(rebuilt)
    }
}

/// Epoch seconds of the earliest message of a container already read.
// A `Result` in both builds, so the two callers read alike.
#[allow(clippy::unnecessary_wraps)]
fn container_first_message_of(rebuilt: super::vcon_input::Rebuilt) -> Result<Option<f64>> {
    #[cfg(feature = "vcon")]
    {
        Ok(rebuilt
            .first_message
            .map(|t| t.timestamp() as f64 + f64::from(t.timestamp_subsec_micros()) / 1_000_000.0))
    }
    #[cfg(not(feature = "vcon"))]
    {
        let _ = rebuilt;
        Ok(None)
    }
}

/// Warn when consecutive files overlap in time.
///
/// A clean ring buffer hands over cleanly: each file starts after the previous
/// one ends. Overlap means the set is not one sequence — most often two
/// capture runs, or the same traffic collected on two interfaces, mixed into
/// one directory. sipnab will still read it, and the result will double-count
/// packets that appear twice, so this says so rather than letting the totals
/// quietly disagree with reality.
fn warn_on_overlap(resolved: &[ResolvedInput]) {
    for (i, j) in same_instant_pairs(resolved) {
        tracing::warn!(
            "'{}' and '{}' start at the same instant — if these are two captures of \
             the same traffic, packets present in both are counted twice",
            resolved[i].name(),
            resolved[j].name()
        );
    }
}

/// How close two first-packet times have to be to count as the same instant.
///
/// One millisecond, and the two bounds it sits between are far away in both
/// directions. Below it: two captures of the same traffic — a second `tcpdump`
/// run, or the same call collected on two interfaces — see each packet within
/// the host's timestamping jitter of each other, microseconds apart, never on
/// the same bit pattern. Above it: consecutive members of a real `tcpdump -C -W`
/// ring buffer are seconds to minutes apart, so no clean handover comes close.
///
/// Explicitly **not** `f64::EPSILON`, which was the original test. `f64::EPSILON`
/// is 2.2e-16 — the gap between 1.0 and its successor — while these are epoch
/// seconds of magnitude 1.5e9, where one ULP is already ~2.4e-7. As an absolute
/// tolerance it degenerated to exact bit equality, and the warning below had
/// therefore never fired.
const SAME_INSTANT_SECS: f64 = 1e-3;

/// Indices of consecutive files whose first packets fall at the same instant.
///
/// Split out of [`warn_on_overlap`] so the comparison itself is testable.
///
/// This is the half of "overlap" that can be had without reading anything: a
/// file's END time is not known until its last packet has been read, so the
/// previous-end-against-next-start test lives in
/// [`super::file::capture_files`], where the packets stream past anyway. Two
/// files that START together is the shape the duplicated-capture case takes,
/// and catching it here reports it before the analysis rather than after.
fn same_instant_pairs(resolved: &[ResolvedInput]) -> Vec<(usize, usize)> {
    let starts: Vec<(usize, f64)> = resolved
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.first_packet.map(|t| (i, t)))
        .collect();
    let mut pairs = Vec::new();
    for pair in starts.windows(2) {
        let (i, a) = pair[0];
        let (j, b) = pair[1];
        if (b - a).abs() < SAME_INSTANT_SECS {
            pairs.push((i, j));
        }
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    fn samples() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples")
    }

    fn spec(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    // ---- a set opened up front and judged through its descriptors ----
    //
    // Each test removes the files after they are opened and before they are
    // judged: a judge that opened any of them by path would find nothing.

    /// Write `files` into a new directory and return it with their paths.
    fn written(files: &[(&str, Vec<u8>)]) -> Result<(tempfile::TempDir, Vec<PathBuf>), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let mut paths = Vec::new();
        for (name, bytes) in files {
            let path = root.path().join(name);
            std::fs::write(&path, bytes).map_err(|e| format!("write {name}: {e:?}"))?;
            paths.push(path);
        }
        Ok((root, paths))
    }

    /// Name `specs`, open the set, remove every named file, and judge it.
    fn judged_after_removal(specs: &[String]) -> Result<Result<OpenedSet, String>, TestError> {
        let options = ResolveOptions::default();
        let named = name_candidates(specs, &options).map_err(|e| format!("naming: {e:#}"))?;
        let paths: Vec<PathBuf> = named.paths().map(Path::to_path_buf).collect();
        let opened = named.open_up_front();
        for path in &paths {
            std::fs::remove_file(path).map_err(|e| format!("remove: {e:?}"))?;
        }
        Ok(resolve_opened(opened, &options).map_err(|e| format!("{e:#}")))
    }

    #[test]
    fn an_opened_set_resolves_in_packet_order_with_no_path_left() -> Result<(), TestError> {
        let (_root, paths) = written(&[
            ("later.pcap", pcap_at(2_000, b"b")),
            ("earlier.pcap", pcap_at(1_000, b"a")),
        ])?;
        let set = judged_after_removal(&[spec(&paths[0]), spec(&paths[1])])??;
        let order: Vec<&Path> = set.inputs.iter().map(|r| r.path.as_path()).collect();
        assert_eq!(
            order,
            [paths[1].as_path(), paths[0].as_path()],
            "the set is ordered by first packet, read through the descriptors"
        );
        assert_eq!(
            set.inputs[0].first_packet,
            Some(1_000.0),
            "the first packet's time was read through the descriptor"
        );
        Ok(())
    }

    #[test]
    fn each_resolved_file_keeps_the_descriptor_it_was_opened_with() -> Result<(), TestError> {
        use std::io::Read as _;
        let bytes = pcap_at(1_000, b"payload");
        let (_root, paths) = written(&[("a.pcap", bytes.clone())])?;
        let mut set = judged_after_removal(&[spec(&paths[0])])??;
        let file = set.take_handle(&paths[0]).ok_or("no descriptor")?;
        let mut read = Vec::new();
        crate::capture::file::rewound(&file)
            .and_then(|mut f| f.read_to_end(&mut read))
            .map_err(|e| format!("read: {e:?}"))?;
        assert_eq!(read, bytes, "the descriptor reads the removed file");
        assert!(
            set.take_handle(&paths[0]).is_none(),
            "a descriptor is taken once"
        );
        Ok(())
    }

    #[test]
    fn an_opened_gzip_capture_is_inflated_from_its_descriptor() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap.gz", gzip(&pcap_at(1_500, b"z"))?)])?;
        let mut set = judged_after_removal(&[spec(&paths[0])])??;
        assert_eq!(set.inputs.len(), 1, "one capture");
        assert_eq!(
            set.inputs[0].first_packet,
            Some(1_500.0),
            "probed after inflation"
        );
        // The judge inflated it into a file of its own, which it reads by
        // path: the compressed file's descriptor is not needed again.
        let inflated = set.inputs[0].path.clone();
        assert_ne!(inflated, paths[0], "the capture is the inflated copy");
        assert!(inflated.is_file(), "the inflated copy was written out");
        assert_eq!(
            set.inputs[0].name(),
            paths[0].display().to_string(),
            "it goes by the compressed file's name"
        );
        assert!(
            set.take_handle(&inflated).is_none(),
            "an inflated copy has no descriptor"
        );
        Ok(())
    }

    #[test]
    fn an_opened_archive_resolves_to_members_read_by_path() -> Result<(), TestError> {
        let tar = tar_of(&[
            ("set/later.pcap", &pcap_at(2_000, b"b")),
            ("set/earlier.pcap", &pcap_at(1_000, b"a")),
        ]);
        let (_root, paths) = written(&[("set.tgz", gzip(&tar)?)])?;
        let mut set = judged_after_removal(&[spec(&paths[0])])??;
        let names: Vec<String> = set.inputs.iter().map(|r| r.name().to_string()).collect();
        assert_eq!(
            names,
            [
                format!("{}/set/earlier.pcap", paths[0].display()),
                format!("{}/set/later.pcap", paths[0].display()),
            ],
            "the members, labeled and in packet order"
        );
        for input in std::mem::take(&mut set.inputs) {
            assert!(input.path.is_file(), "the member was written out");
            assert!(
                set.take_handle(&input.path).is_none(),
                "a member has no descriptor: the judge wrote it and reads it by path"
            );
        }
        Ok(())
    }

    #[test]
    fn a_directory_is_named_before_any_file_is_read() -> Result<(), TestError> {
        let (root, _paths) = written(&[
            ("a.pcap", pcap_at(1_000, b"a")),
            ("b.pcap", pcap_at(2_000, b"b")),
        ])?;
        let named = name_candidates(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("naming: {e:#}"))?;
        assert_eq!(named.len(), 2, "both files are candidates");
        assert!(!named.is_empty(), "the set is not empty");
        let set = judged_after_removal(&[spec(root.path())])??;
        assert_eq!(
            set.inputs.len(),
            2,
            "both were judged through their descriptors"
        );
        Ok(())
    }

    #[test]
    fn a_file_named_twice_is_one_candidate() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let named = name_candidates(
            &[spec(&paths[0]), spec(&paths[0])],
            &ResolveOptions::default(),
        )
        .map_err(|e| format!("naming: {e:#}"))?;
        assert_eq!(
            named.paths().collect::<Vec<_>>(),
            [paths[0].as_path()],
            "a duplicate is dropped at naming, so it costs no descriptor"
        );
        Ok(())
    }

    #[test]
    fn naming_no_spec_is_refused() {
        let refused = name_candidates(&[], &ResolveOptions::default());
        assert!(
            refused.is_err_and(|e| e.to_string().contains("no capture input given")),
            "an empty set is refused at naming"
        );
    }

    #[test]
    fn naming_a_bad_name_pattern_is_refused() -> Result<(), TestError> {
        let (root, _paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let options = ResolveOptions {
            name_glob: Some("[".to_string()),
            ..ResolveOptions::default()
        };
        let refused = name_candidates(&[spec(root.path())], &options);
        assert!(
            refused.is_err_and(|e| format!("{e:#}").contains("bad filename pattern")),
            "a pattern that does not compile is refused at naming"
        );
        Ok(())
    }

    #[test]
    fn a_named_file_that_is_no_capture_fails_the_opened_set() -> Result<(), TestError> {
        let (_root, paths) = written(&[("notes.pcap", b"this is not a capture".to_vec())])?;
        let refused = judged_after_removal(&[spec(&paths[0])])?;
        let why = refused.err().ok_or("a text file resolved")?;
        assert!(
            why.contains("cannot read capture") && why.contains("named with -I"),
            "the refusal names the file the operator named: {why}"
        );
        Ok(())
    }

    #[test]
    fn a_named_file_that_did_not_open_fails_the_set_with_the_opens_error() -> Result<(), TestError>
    {
        let (root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let named = name_candidates(&[spec(&paths[0])], &ResolveOptions::default())
            .map_err(|e| format!("naming: {e:#}"))?;
        // Removed between naming and opening: the open fails, and the judge
        // reports that error instead of trying the path.
        std::fs::remove_file(&paths[0]).map_err(|e| format!("remove: {e:?}"))?;
        let refused = resolve_opened(named.open_up_front(), &ResolveOptions::default());
        let why = format!("{:#}", refused.err().ok_or("resolved")?);
        assert!(
            why.contains("cannot read capture") && why.contains("No such file"),
            "the open's own error is reported: {why}"
        );
        drop(root);
        Ok(())
    }

    #[test]
    fn a_found_file_that_is_no_capture_is_skipped_in_an_opened_set() -> Result<(), TestError> {
        let (root, paths) = written(&[
            ("a.pcap", pcap_at(1_000, b"a")),
            ("junk.pcap", b"junk".to_vec()),
        ])?;
        let set = judged_after_removal(&[spec(root.path())])??;
        let kept: Vec<&Path> = set.inputs.iter().map(|r| r.path.as_path()).collect();
        assert_eq!(
            kept,
            [paths[0].as_path()],
            "the file found in the directory is skipped; the capture stays"
        );
        Ok(())
    }

    #[test]
    fn an_opened_set_with_no_capture_names_the_specs() -> Result<(), TestError> {
        let (root, _paths) = written(&[("junk.pcap", b"junk".to_vec())])?;
        let refused = judged_after_removal(&[spec(root.path())])?;
        let why = refused.err().ok_or("resolved")?;
        assert!(
            why.contains(&spec(root.path())),
            "the refusal names what was asked for: {why}"
        );
        Ok(())
    }

    #[test]
    fn one_opened_archive_resolves_as_a_set() -> Result<(), TestError> {
        let tar = tar_of(&[("m.pcap", &pcap_at(1_000, b"a"))]);
        let (_root, paths) = written(&[("set.tar", tar)])?;
        let file =
            crate::capture::file::open_up_front(&paths[0]).map_err(|e| format!("open: {e:?}"))?;
        std::fs::remove_file(&paths[0]).map_err(|e| format!("remove: {e:?}"))?;
        let set = resolve_set_opened(&paths[0], file).map_err(|e| format!("{e:#}"))?;
        assert_eq!(
            set.inputs.len(),
            1,
            "the archive's one member, walked through the descriptor"
        );
        Ok(())
    }

    #[test]
    fn the_judge_reads_a_set_by_path_as_it_reads_one_opened() -> Result<(), TestError> {
        let (_root, paths) = written(&[
            ("later.pcap", pcap_at(2_000, b"b")),
            ("earlier.pcap", pcap_at(1_000, b"a")),
        ])?;
        let specs = [spec(&paths[0]), spec(&paths[1])];
        let options = ResolveOptions::default();
        let by_path = resolve(&specs, &options).map_err(|e| format!("{e:#}"))?;
        let named = name_candidates(&specs, &options).map_err(|e| format!("{e:#}"))?;
        let opened =
            resolve_opened(named.open_up_front(), &options).map_err(|e| format!("{e:#}"))?;
        let key = |inputs: &[ResolvedInput]| -> Vec<(PathBuf, Option<u64>)> {
            inputs
                .iter()
                .map(|r| (r.path.clone(), r.first_packet.map(f64::to_bits)))
                .collect()
        };
        assert_eq!(
            key(&by_path),
            key(&opened.inputs),
            "one judge, two ways to reach a file"
        );
        Ok(())
    }

    // ---- a set named at plan time and judged later (NamedSet) ----

    /// Name `specs` as `plan` does, opened up front when `open_now`.
    fn named_set(specs: &[String], open_now: bool) -> Result<NamedSet, TestError> {
        let named =
            name_candidates(specs, &ResolveOptions::default()).map_err(|e| format!("{e:#}"))?;
        Ok(NamedSet::new(named, open_now))
    }

    /// Remove every file in `paths`.
    fn remove_all(paths: &[PathBuf]) -> Result<(), TestError> {
        for path in paths {
            std::fs::remove_file(path).map_err(|e| format!("remove: {e:?}"))?;
        }
        Ok(())
    }

    #[test]
    fn success_a_set_named_to_be_opened_is_judged_through_its_descriptors() -> Result<(), TestError>
    {
        let (_root, paths) = written(&[
            ("later.pcap", pcap_at(2_000, b"b")),
            ("earlier.pcap", pcap_at(1_000, b"a")),
        ])?;
        let named = named_set(&[spec(&paths[0]), spec(&paths[1])], true)?;
        remove_all(&paths)?;
        let set = named
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("a set opened at plan time must judge after removal: {e:#}"))?;
        assert_eq!(
            set.paths(),
            [paths[1].clone(), paths[0].clone()],
            "judged through the descriptors, ordered by first packet"
        );
        Ok(())
    }

    #[test]
    fn success_a_set_named_by_path_is_judged_by_path() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let named = named_set(&[spec(&paths[0])], false)?;
        assert!(!named.is_opened(), "a set named by path is not opened");
        let mut set = named
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?;
        assert_eq!(set.paths(), [paths[0].clone()], "the one file");
        assert!(
            set.take_handle(&paths[0]).is_none(),
            "a set judged by path holds no descriptor"
        );
        Ok(())
    }

    #[test]
    fn success_a_set_named_to_be_opened_says_so() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        assert!(
            named_set(&[spec(&paths[0])], true)?.is_opened(),
            "a set opened at plan time says so"
        );
        Ok(())
    }

    #[test]
    fn success_a_named_set_lists_its_candidates_before_judging() -> Result<(), TestError> {
        let (root, paths) = written(&[
            ("b.pcap", pcap_at(1_000, b"b")),
            ("a.pcap", b"not judged yet".to_vec()),
        ])?;
        for open_now in [false, true] {
            let named = named_set(&[spec(&paths[0]), spec(&paths[1])], open_now)?;
            assert_eq!(
                named.paths(),
                paths,
                "the names, in naming order, open_now={open_now}"
            );
            assert_eq!(named.len(), 2, "two names, open_now={open_now}");
            assert!(!named.is_empty(), "not empty, open_now={open_now}");
        }
        drop(root);
        Ok(())
    }

    #[test]
    fn success_reading_an_opened_set_hands_each_named_file_its_descriptor() -> Result<(), TestError>
    {
        use std::io::Read as _;
        let bytes = pcap_at(1_000, b"payload");
        let (_root, paths) = written(&[("a.pcap", bytes.clone())])?;
        let set = named_set(&[spec(&paths[0])], true)?
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?;
        remove_all(&paths)?;
        let (order, files) = set.into_reading(true);
        assert_eq!(order, paths, "the one path");
        let files = files.ok_or("a set read up front hands its open results")?;
        assert_eq!(files.len(), 1, "one open result per path");
        let mut read = Vec::new();
        let file = files
            .into_iter()
            .next()
            .ok_or("no result")?
            .map_err(|e| format!("the named file's descriptor: {e:?}"))?;
        crate::capture::file::rewound(&file)
            .and_then(|mut f| f.read_to_end(&mut read))
            .map_err(|e| format!("read: {e:?}"))?;
        assert_eq!(read, bytes, "the descriptor reads the removed file");
        Ok(())
    }

    #[test]
    fn success_reading_an_opened_set_opens_an_inflated_member_by_path() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap.gz", gzip(&pcap_at(1_500, b"z"))?)])?;
        let set = named_set(&[spec(&paths[0])], true)?
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?;
        let (order, files) = set.into_reading(true);
        assert_eq!(order.len(), 1, "one capture");
        assert_ne!(order[0], paths[0], "the capture read is the inflated copy");
        let files = files.ok_or("a set read up front hands its open results")?;
        assert!(
            files.first().is_some_and(Result::is_ok),
            "the inflated member was opened by the process that wrote it: {files:?}"
        );
        Ok(())
    }

    #[test]
    fn success_reading_a_set_by_path_hands_no_descriptors() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let set = named_set(&[spec(&paths[0])], false)?
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?;
        let (order, files) = set.into_reading(false);
        assert_eq!(order, paths, "the one path");
        assert!(files.is_none(), "each file is opened when its turn comes");
        Ok(())
    }

    #[test]
    fn failure_a_set_named_by_path_fails_when_a_named_file_goes_before_judging()
    -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let named = named_set(&[spec(&paths[0])], false)?;
        remove_all(&paths)?;
        let refused = named.resolve(&ResolveOptions::default());
        let why = format!("{:#}", refused.err().ok_or("a removed file resolved")?);
        assert!(
            why.contains("named with -I"),
            "the file the operator named is reported: {why}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_set_opened_after_a_file_went_reports_the_opens_error() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let named = name_candidates(&[spec(&paths[0])], &ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?;
        remove_all(&paths)?;
        let refused = NamedSet::new(named, true).resolve(&ResolveOptions::default());
        let why = format!("{:#}", refused.err().ok_or("resolved")?);
        assert!(
            why.contains("cannot read capture") && why.contains("No such file"),
            "the open's own error is reported: {why}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_named_set_of_no_capture_names_the_specs_either_way() -> Result<(), TestError> {
        let (root, _paths) = written(&[("junk.pcap", b"junk".to_vec())])?;
        for open_now in [false, true] {
            let refused =
                named_set(&[spec(root.path())], open_now)?.resolve(&ResolveOptions::default());
            let why = format!("{:#}", refused.err().ok_or("junk resolved")?);
            assert!(
                why.contains("no readable capture files") && why.contains(&spec(root.path())),
                "open_now={open_now}: the refusal names what was asked for: {why}"
            );
        }
        Ok(())
    }

    #[test]
    fn failure_a_named_file_that_is_no_capture_fails_either_way() -> Result<(), TestError> {
        let (_root, paths) = written(&[("notes.pcap", b"this is not a capture".to_vec())])?;
        for open_now in [false, true] {
            let refused =
                named_set(&[spec(&paths[0])], open_now)?.resolve(&ResolveOptions::default());
            let why = format!("{:#}", refused.err().ok_or("a text file resolved")?);
            assert!(
                why.contains("cannot read capture") && why.contains("named with -I"),
                "open_now={open_now}: the refusal names the file: {why}"
            );
        }
        Ok(())
    }

    #[test]
    fn failure_reading_keeps_the_error_of_a_member_gone_before_its_open() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap.gz", gzip(&pcap_at(1_500, b"z"))?)])?;
        let set = named_set(&[spec(&paths[0])], true)?
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?;
        remove_all(&set.paths())?;
        let (_order, files) = set.into_reading(true);
        let files = files.ok_or("a set read up front hands its open results")?;
        assert!(
            files.first().is_some_and(Result::is_err),
            "a member that went before its open keeps its error for the reader: {files:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_a_file_named_twice_is_one_name_and_one_descriptor() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let named = named_set(&[spec(&paths[0]), spec(&paths[0])], true)?;
        assert_eq!(named.len(), 1, "the duplicate is dropped at naming");
        let (order, files) = named
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?
            .into_reading(true);
        assert_eq!(order.len(), 1, "read once");
        assert_eq!(
            files.map(|f| f.len()),
            Some(1),
            "one descriptor for the one file"
        );
        Ok(())
    }

    #[test]
    fn edge_a_found_file_that_will_not_open_is_skipped_in_a_set_opened_up_front()
    -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let (root, paths) = written(&[
            ("a.pcap", pcap_at(1_000, b"a")),
            ("b.pcap", pcap_at(2_000, b"b")),
        ])?;
        std::fs::set_permissions(&paths[1], std::fs::Permissions::from_mode(0o000))
            .map_err(|e| format!("chmod: {e:?}"))?;
        // Root opens a 0000 file; the skip is what an ordinary user sees.
        if !crate::test_prereq::not_root(std::fs::File::open(&paths[1]).is_ok()) {
            return Ok(());
        }
        let set = named_set(&[spec(root.path())], true)?
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("a found file that will not open must not fail the set: {e:#}"))?;
        assert_eq!(set.paths(), [paths[0].clone()], "the readable file stays");
        Ok(())
    }

    /// Options that refuse every unwrap.
    fn refusing() -> ResolveOptions {
        ResolveOptions {
            refuse_unwrap: true,
            ..ResolveOptions::default()
        }
    }

    /// The file a refused unwrap names, from `refused`.
    fn refused_at(refused: anyhow::Result<OpenedSet>) -> Result<PathBuf, TestError> {
        let e = refused.err().ok_or("a refused unwrap resolved")?;
        let why = format!("{e:#}");
        Ok(e.downcast::<UnwrapRefused>()
            .map_err(|_| format!("not an UnwrapRefused: {why}"))?
            .path)
    }

    #[test]
    fn failure_an_unwrap_refusal_refuses_a_compressed_capture_naming_it() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap.gz", gzip(&pcap_at(1_500, b"z"))?)])?;
        let refused = named_set(&[spec(&paths[0])], true)?.resolve(&refusing());
        assert_eq!(
            refused_at(refused)?,
            paths[0],
            "the refusal names the file that needed unpacking"
        );
        Ok(())
    }

    #[test]
    fn failure_an_unwrap_refusal_refuses_before_anything_is_unpacked() -> Result<(), TestError> {
        // gzip's magic, then no stream: unpacking it would fail on its own.
        let mut broken = gzip(&pcap_at(1_500, b"z"))?;
        broken.truncate(12);
        let (_root, paths) = written(&[("broken.pcap.gz", broken)])?;
        let refused = named_set(&[spec(&paths[0])], true)?.resolve(&refusing());
        assert_eq!(
            refused_at(refused)?,
            paths[0],
            "the refusal comes before the stream is read"
        );
        Ok(())
    }

    #[test]
    fn failure_an_unwrap_refusal_refuses_a_found_archive_too() -> Result<(), TestError> {
        let (root, _paths) = written(&[
            ("a.pcap", pcap_at(1_000, b"a")),
            ("b.pcap.gz", gzip(&pcap_at(2_000, b"b"))?),
        ])?;
        let refused = named_set(&[spec(root.path())], true)?.resolve(&refusing());
        assert_eq!(
            refused_at(refused)?.file_name(),
            Some(std::ffi::OsStr::new("b.pcap.gz")),
            "a found archive the run cannot unwrap is refused, not skipped in silence"
        );
        Ok(())
    }

    #[test]
    fn success_an_unwrap_refusal_leaves_a_plain_capture_alone() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap", pcap_at(1_000, b"a"))])?;
        let set = named_set(&[spec(&paths[0])], true)?
            .resolve(&refusing())
            .map_err(|e| format!("a capture needs no unwrap: {e:#}"))?;
        assert_eq!(set.paths(), paths, "read as it is");
        Ok(())
    }

    #[test]
    fn edge_an_unwrap_refusal_applies_to_a_set_read_by_path() -> Result<(), TestError> {
        let (_root, paths) = written(&[("a.pcap.gz", gzip(&pcap_at(1_500, b"z"))?)])?;
        let refused = resolve(&[spec(&paths[0])], &refusing());
        let why = format!("{:#}", refused.err().ok_or("resolved")?);
        assert!(
            why.starts_with(&format!("cannot unpack '{}'", paths[0].display())),
            "one rule for both: {why}"
        );
        Ok(())
    }

    #[test]
    fn edge_an_opened_archive_hands_each_member_an_open_result() -> Result<(), TestError> {
        let tar = tar_of(&[
            ("set/later.pcap", &pcap_at(2_000, b"b")),
            ("set/earlier.pcap", &pcap_at(1_000, b"a")),
        ]);
        let (_root, paths) = written(&[("set.tgz", gzip(&tar)?)])?;
        let named = named_set(&[spec(&paths[0])], true)?;
        remove_all(&paths)?;
        let (order, files) = named
            .resolve(&ResolveOptions::default())
            .map_err(|e| format!("{e:#}"))?
            .into_reading(true);
        let files = files.ok_or("a set read up front hands its open results")?;
        assert_eq!(order.len(), 2, "two members");
        assert_eq!(files.len(), order.len(), "one open result per member");
        assert!(
            files.iter().all(Result::is_ok),
            "each member written out was opened: {files:?}"
        );
        Ok(())
    }

    /// A single file still resolves to exactly itself. This is the
    /// overwhelmingly common case and must not change shape.
    #[test]
    fn a_single_file_resolves_to_itself() -> Result<(), TestError> {
        let f = samples().join("sip-rtp-g711.pcap");
        let out = resolve(&[spec(&f)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path, f);
        assert!(out[0].first_packet.is_some());
        Ok(())
    }

    /// Extension-free and odd-suffix files are captures too, which is why the
    /// probe opens the file instead of reading its name.
    #[test]
    fn a_capture_without_a_pcap_extension_is_accepted() -> Result<(), TestError> {
        let f = samples().join("SIP_CALL_RTP_G711");
        assert_eq!(f.extension(), None, "fixture must have no extension");
        let out = resolve(&[spec(&f)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1);
        Ok(())
    }

    /// Repeating -I builds one ordered set.
    #[test]
    fn repeated_specs_combine() -> Result<(), TestError> {
        let a = samples().join("sip-rtp-g711.pcap");
        let b = samples().join("sip-rtp-g729a.pcap");
        let out = resolve(&[spec(&a), spec(&b)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 2);
        Ok(())
    }

    /// The same file named twice is read once. Reading it twice would double
    /// every dialog and stream count in the report.
    #[test]
    fn the_same_file_twice_is_read_once() -> Result<(), TestError> {
        let a = samples().join("sip-rtp-g711.pcap");
        let out = resolve(&[spec(&a), spec(&a)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "duplicates must collapse, got {out:?}");
        Ok(())
    }

    /// A glob expands internally, because the shell does not when the pattern
    /// is quoted — and in an MCP config or an SSH command line there is no
    /// shell at all.
    #[test]
    fn a_glob_expands_without_a_shell() -> Result<(), TestError> {
        let pattern = format!("{}/sip-rtp-*.pcap", samples().display());
        let out = resolve(&[pattern], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert!(
            out.len() >= 3,
            "sip-rtp-g711/g722/g729a at least, got {}",
            out.len()
        );
        Ok(())
    }

    /// A directory resolves to the captures inside it, skipping whatever else
    /// is there — including the NetMon file libpcap cannot open.
    #[test]
    fn a_directory_resolves_to_its_captures() -> Result<(), TestError> {
        let out = resolve(&[spec(&samples())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert!(
            out.len() > 20,
            "sample dir has many captures, got {}",
            out.len()
        );
        assert!(
            !out.iter().any(|r| r.path.ends_with("c07-sip-r2.cap")),
            "the NetMon capture cannot be opened by libpcap and must be skipped, \
             not carried into the read set"
        );
        Ok(())
    }

    /// Naming that same unreadable file directly is an error, because the
    /// operator asked for it specifically.
    #[test]
    fn an_explicitly_named_unreadable_file_is_an_error() -> Result<(), TestError> {
        let f = samples().join("c07-sip-r2.cap");
        let err = resolve(&[spec(&f)], &ResolveOptions::default())
            .err()
            .ok_or("NetMon must not resolve silently")?;
        let msg = format!("{err:#}");
        assert!(
            msg.contains("cannot read capture"),
            "the error must name the file and say it was requested: {msg}"
        );
        Ok(())
    }

    /// The name glob narrows a directory.
    #[test]
    fn a_name_glob_narrows_a_directory() -> Result<(), TestError> {
        let opts = ResolveOptions {
            name_glob: Some("sip-rtp-g7*.pcap".to_string()),
            ..Default::default()
        };
        let out = resolve(&[spec(&samples())], &opts).map_err(|e| format!("resolve: {e:?}"))?;
        assert!(!out.is_empty());
        assert!(
            out.iter().all(|r| r
                .path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("sip-rtp-g7"))),
            "every match must satisfy the pattern: {out:?}"
        );
        Ok(())
    }

    /// Recursion is off unless asked for.
    #[test]
    fn recursion_is_opt_in() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let sub = root.path().join("archive");
        std::fs::create_dir(&sub).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("top.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g729a.pcap"),
            sub.join("buried.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;

        let shallow = resolve(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(
            shallow.len(),
            1,
            "the subdirectory must stay out unless asked for: {shallow:?}"
        );

        let deep = resolve(
            &[spec(root.path())],
            &ResolveOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(deep.len(), 2, "recursive must reach the subdirectory");
        Ok(())
    }

    /// Ordering follows the packets, not the names. Built to mirror the
    /// wrapped ring buffer that motivated this: the file whose name sorts
    /// first holds the LATER traffic.
    #[test]
    fn ordering_is_chronological_not_alphabetical() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        // sip-rtp-g711.pcap is from 2016; register-invite-reinvite-bye is not.
        // Whichever is older, name them so that alphabetical order is the
        // OPPOSITE of chronological, then assert resolve() ignores the names.
        let a = samples().join("sip-rtp-g711.pcap");
        let b = samples().join("sip-register.pcap");
        let ta = first_packet_time(&a)
            .map_err(|e| format!("open: {e:?}"))?
            .ok_or("packets")?;
        let tb = first_packet_time(&b)
            .map_err(|e| format!("open: {e:?}"))?
            .ok_or("packets")?;
        let (older, newer) = if ta < tb { (&a, &b) } else { (&b, &a) };

        // "zzz" holds the older traffic, "aaa" the newer.
        let zzz = root.path().join("zzz-first-in-time.pcap");
        let aaa = root.path().join("aaa-second-in-time.pcap");
        std::fs::copy(older, &zzz).map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(newer, &aaa).map_err(|e| format!("copy: {e:?}"))?;

        let out = resolve(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0].path, zzz,
            "the file holding the EARLIER packets must be read first even though \
             its name sorts last; got {out:?}"
        );
        Ok(())
    }

    /// A gzip member sits in the same set as a plain one, ordered by content.
    #[test]
    fn compressed_and_uncompressed_mix_in_one_set() -> Result<(), TestError> {
        use std::io::Write;
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;

        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("plain.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;

        let raw = std::fs::read(samples().join("sip-register.pcap"))
            .map_err(|e| format!("read: {e:?}"))?;
        let gz_path = root.path().join("squeezed.pcap.gz");
        let mut enc = flate2::write::GzEncoder::new(
            std::fs::File::create(&gz_path).map_err(|e| format!("create: {e:?}"))?,
            flate2::Compression::fast(),
        );
        enc.write_all(&raw)
            .map_err(|e| format!("compress: {e:?}"))?;
        enc.finish().map_err(|e| format!("finish: {e:?}"))?;

        // `resolve_set`, not `resolve`: the gzip member is inflated to a file
        // the set owns, and `resolve` would hand that file to the run-long
        // holder a test process never releases.
        let out = resolve_set(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 2, "both members must resolve: {out:?}");
        assert!(
            out.iter().all(|r| r.first_packet.is_some()),
            "the gzip member must be probed through the decompressor, not skipped: {out:?}"
        );
        Ok(())
    }

    /// A one-packet classic pcap whose packet is stamped `secs`.
    fn pcap_at(secs: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        for v in [
            0u32,
            0,
            65535,
            1,
            secs,
            0,
            payload.len() as u32,
            payload.len() as u32,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    fn gzip(data: &[u8]) -> Result<Vec<u8>, TestError> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(data).map_err(|e| format!("gzip: {e:?}"))?;
        Ok(enc.finish().map_err(|e| format!("gzip: {e:?}"))?)
    }

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use crate::capture::archive::tar::testutil::{Spec, build};
        let specs: Vec<Spec<'_>> = entries.iter().map(|(n, d)| Spec::file(n, d)).collect();
        build(&specs)
    }

    /// A `.tgz` resolves to its capture members, ordered by their packets and
    /// not by where they sit in the archive, each named `<archive>/<member>`.
    #[test]
    fn an_archive_resolves_to_its_members_in_timestamp_order() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let tar = tar_of(&[
            ("set/later.pcap", &pcap_at(2_000, b"b")),
            ("set/earlier.pcap", &pcap_at(1_000, b"a")),
        ]);
        let tgz = root.path().join("set.tgz");
        std::fs::write(&tgz, gzip(&tar)?).map_err(|e| format!("write: {e:?}"))?;

        let (set, tally) = resolve_counting(&[spec(&tgz)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        let names: Vec<String> = set.inputs.iter().map(|r| r.name().to_string()).collect();
        let root_name = tgz.display().to_string();
        assert_eq!(
            names,
            vec![
                format!("{root_name}/set/earlier.pcap"),
                format!("{root_name}/set/later.pcap")
            ]
        );
        assert!(!tally.dropped_any(), "{tally:?}");
        assert!(
            set.inputs.iter().all(|r| r.path.is_file() && r.path != tgz),
            "each member is read from a file of its own"
        );
        Ok(())
    }

    /// An archive found by walking a directory joins that directory's set,
    /// the same way any other capture in it does.
    #[test]
    fn an_archive_inside_a_directory_joins_its_set() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(root.path().join("loose.pcap"), pcap_at(3_000, b"c"))
            .map_err(|e| format!("write: {e:?}"))?;
        std::fs::write(
            root.path().join("bundle.tar"),
            tar_of(&[
                ("x.pcap", &pcap_at(1_000, b"x")),
                ("y.pcap", &pcap_at(2_000, b"y")),
            ]),
        )
        .map_err(|e| format!("write: {e:?}"))?;
        let (set, _) = resolve_counting(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        let names: Vec<String> = set
            .inputs
            .iter()
            .map(|r| {
                Path::new(&*r.name())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string()
            })
            .collect();
        assert_eq!(names, vec!["x.pcap", "y.pcap", "loose.pcap"]);
        Ok(())
    }

    /// Members that are not captures are counted and named, never silently
    /// dropped, and never cost the rest of the archive.
    #[test]
    fn non_capture_members_are_counted_in_the_reconciling_line() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let tar = tar_of(&[
            ("empty.pcap", b""),
            ("notes.txt", b"a note, not a capture"),
            ("ok.pcap", &pcap_at(1_000, b"ok")),
        ]);
        let path = root.path().join("mixed.tar");
        std::fs::write(&path, tar).map_err(|e| format!("write: {e:?}"))?;
        let (set, tally) = resolve_counting(&[spec(&path)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(set.inputs.len(), 1);
        assert_eq!(tally.members_skipped, 2, "{tally:?}");
        assert!(
            tally.lossy(),
            "a member that was not read is reported as a warning"
        );
        let line = tally.summary(set.inputs.len(), false);
        assert!(line.contains("2 archive member(s)"), "{line}");
        Ok(())
    }

    /// An unpacked member at `path` with the given encryption.
    fn member(
        path: &Path,
        label: &str,
        encryption: crate::capture::archive::Encryption,
    ) -> crate::capture::archive::Member {
        crate::capture::archive::Member {
            label: label.to_string(),
            path: path.to_path_buf(),
            layers: vec![
                crate::capture::archive::Layer::Gzip,
                crate::capture::archive::Layer::Tar,
            ],
            cut_short: None,
            encryption,
        }
    }

    /// A member that was not unpacked, for `reason`, with the given encryption.
    fn skipped(
        label: &str,
        reason: crate::capture::archive::SkipReason,
        encryption: crate::capture::archive::Encryption,
    ) -> crate::capture::archive::Skipped {
        crate::capture::archive::Skipped {
            label: label.to_string(),
            reason,
            encryption,
        }
    }

    /// Every way an archive member goes unread is counted under its own
    /// heading: filtered by name, skipped (locked ones also as locked), and
    /// each point where the archive stopped short.
    #[test]
    fn members_not_unpacked_are_counted_by_reason() {
        use crate::capture::archive::{Encryption, SkipReason, Stop};
        let mut tally = ResolveTally::default();
        tally.note_members_not_unpacked(
            Path::new("a.zip"),
            3,
            &[
                skipped(
                    "a.zip/x.pcap",
                    SkipReason::EncryptedNoPassword,
                    Encryption::Aes256,
                ),
                skipped("a.zip/y.pcap", SkipReason::Empty, Encryption::None),
            ],
            &[Stop::EntryCap { limit: 1 }],
        );
        assert_eq!(tally.filtered_out, 3);
        assert_eq!(tally.members_skipped, 2);
        assert_eq!(tally.members_locked, 1);
        assert_eq!(tally.archives_cut_short, 1);
    }

    /// Decrypted members are counted and returned; an archive is counted as
    /// ZipCrypto once when any entry, read or skipped, used it.
    #[test]
    fn decrypted_members_and_zipcrypto_archives_are_counted() {
        use crate::capture::archive::{Encryption, SkipReason};
        let mut tally = ResolveTally::default();
        let decrypted = tally.note_encryption(
            &[
                member(Path::new("/x/plain"), "a/plain", Encryption::None),
                member(Path::new("/x/aes"), "a/aes", Encryption::Aes256),
                member(Path::new("/x/zc"), "a/zc", Encryption::ZipCrypto),
            ],
            &[],
        );
        assert_eq!(
            decrypted,
            vec![PathBuf::from("/x/aes"), PathBuf::from("/x/zc")]
        );
        assert_eq!(tally.members_decrypted, 2);
        assert_eq!(tally.zipcrypto_archives, 1);

        let mut tally = ResolveTally::default();
        let decrypted = tally.note_encryption(
            &[member(Path::new("/x/plain"), "a/plain", Encryption::None)],
            &[skipped(
                "a/locked",
                SkipReason::EncryptedWrongPassword,
                Encryption::ZipCrypto,
            )],
        );
        assert!(decrypted.is_empty());
        assert_eq!(tally.members_decrypted, 0);
        assert_eq!(
            tally.zipcrypto_archives, 1,
            "a skipped ZipCrypto entry counts"
        );
    }

    /// A member that reads as a capture joins the set under its label; one
    /// that does not is counted as unreadable and left out.
    #[test]
    fn only_readable_members_are_admitted() -> Result<(), TestError> {
        use crate::capture::archive::Encryption;
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let good = root.path().join("good.pcap");
        std::fs::write(&good, pcap_at(1_000, b"g")).map_err(|e| format!("write: {e:?}"))?;
        let bad = root.path().join("bad.pcap");
        let mut truncated = pcap_at(1_000, b"payload");
        truncated.truncate(truncated.len() - 3);
        std::fs::write(&bad, truncated).map_err(|e| format!("write: {e:?}"))?;

        let mut tally = ResolveTally::default();
        let mut resolved = Vec::new();
        let mut labels = Vec::new();
        let read = admit_members(
            &[
                member(&bad, "a.tgz/bad.pcap", Encryption::None),
                member(&good, "a.tgz/good.pcap", Encryption::None),
            ],
            &mut tally,
            &mut resolved,
            &mut labels,
        );
        assert_eq!(read, 1);
        assert_eq!(tally.unreadable, 1);
        assert_eq!(resolved.len(), 1);
        assert_eq!(&*resolved[0].name(), "a.tgz/good.pcap");
        assert_eq!(labels, vec![(good, "a.tgz/good.pcap".to_string())]);
        Ok(())
    }

    /// The layers line names each format the first member came through,
    /// outermost first.
    #[test]
    fn archive_layers_are_named_outermost_first() {
        use crate::capture::archive::Encryption;
        assert_eq!(
            archive_layers(&[member(Path::new("/x"), "a/x", Encryption::None)]),
            "gzip > tar"
        );
        assert_eq!(archive_layers(&[]), "");
    }

    /// The unpack line reconciles: captures to read plus members not read is
    /// every member the archive held.
    #[cfg(feature = "native")]
    #[test]
    fn the_unpack_line_counts_members_not_read() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = root.path().join("mixed.tar");
        let mut truncated = pcap_at(1_000, b"payload");
        truncated.truncate(truncated.len() - 3);
        std::fs::write(
            &path,
            tar_of(&[
                ("empty.pcap", b""),
                ("notes.txt", b"a note, not a capture"),
                ("bad.pcap", &truncated),
                ("ok.pcap", &pcap_at(1_000, b"ok")),
            ]),
        )
        .map_err(|e| format!("write: {e:?}"))?;
        let mut resolved = None;
        let logs = crate::test_utils::capture_logs(tracing::Level::INFO, || {
            resolved = Some(resolve_counting(&[spec(&path)], &ResolveOptions::default()));
        });
        resolved
            .ok_or("the resolve ran")?
            .map_err(|e| format!("resolve: {e:?}"))?;
        // Two members skipped by the unpacker and one unpacked that does not
        // read as a capture: three not read.
        assert!(
            logs.contains("unpacked (tar): 1 capture(s) to read, 3 member(s) not read"),
            "{logs}"
        );
        Ok(())
    }

    /// A glob is recognized by `[` as well as by `*` and `?`.
    #[test]
    fn a_bracket_glob_is_expanded() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(root.path().join("a.pcap"), pcap_at(1_000, b"a"))
            .map_err(|e| format!("write: {e:?}"))?;
        std::fs::write(root.path().join("b.pcap"), pcap_at(2_000, b"b"))
            .map_err(|e| format!("write: {e:?}"))?;
        let pattern = format!("{}/[a].pcap", root.path().display());
        let set = resolve_set(&[pattern], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(set.inputs.len(), 1);
        assert!(set.inputs[0].name().ends_with("a.pcap"));
        Ok(())
    }

    /// What a glob matched and could not use is counted: a directory with no
    /// capture in it as unreachable, a dangling symlink as unusable.
    #[cfg(unix)]
    #[test]
    fn a_glob_counts_the_matches_it_cannot_use() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(root.path().join("a.pcap"), pcap_at(1_000, b"a"))
            .map_err(|e| format!("write: {e:?}"))?;
        std::fs::create_dir(root.path().join("empty")).map_err(|e| format!("mkdir: {e:?}"))?;
        std::os::unix::fs::symlink(root.path().join("gone"), root.path().join("dead.pcap"))
            .map_err(|e| format!("symlink: {e:?}"))?;
        let pattern = format!("{}/*", root.path().display());
        let (set, tally) = resolve_counting(&[pattern], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(set.inputs.len(), 1);
        assert_eq!(tally.unreachable, 1, "{tally:?}");
        assert_eq!(tally.unusable, 1, "{tally:?}");
        Ok(())
    }

    /// A glob match whose own path cannot be read is counted as unreachable
    /// rather than dropped.
    #[cfg(unix)]
    #[test]
    fn a_glob_match_that_cannot_be_read_is_counted() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let open = root.path().join("open");
        let locked = root.path().join("locked");
        std::fs::create_dir(&open).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::create_dir(&locked).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::write(open.join("a.pcap"), pcap_at(1_000, b"a"))
            .map_err(|e| format!("write: {e:?}"))?;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .map_err(|e| format!("chmod: {e:?}"))?;
        let readable_anyway = std::fs::read_dir(&locked).is_ok();
        let pattern = format!("{}/*/*", root.path().display());
        let result = resolve_counting(&[pattern], &ResolveOptions::default());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;
        let (set, tally) = result.map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(set.inputs.len(), 1);
        if !readable_anyway {
            assert_eq!(tally.unreachable, 1, "{tally:?}");
        }
        Ok(())
    }

    /// `--input-name` filters an archive's members the way it filters a
    /// directory's files; it still refuses a single file named directly.
    #[test]
    fn input_name_filters_archive_members() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let tar = tar_of(&[
            ("keep-1.pcap", &pcap_at(1_000, b"1")),
            ("drop.pcap", &pcap_at(2_000, b"2")),
            ("keep-2.pcap", &pcap_at(3_000, b"3")),
        ]);
        let path = root.path().join("ring.tgz");
        std::fs::write(&path, gzip(&tar)?).map_err(|e| format!("write: {e:?}"))?;
        let opts = ResolveOptions {
            name_glob: Some("keep-*".to_string()),
            ..ResolveOptions::default()
        };
        let (set, tally) =
            resolve_counting(&[spec(&path)], &opts).map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(set.inputs.len(), 2);
        assert_eq!(tally.filtered_out, 1);

        let single = root.path().join("one.pcap.gz");
        std::fs::write(&single, gzip(&pcap_at(1_000, b"1"))?)
            .map_err(|e| format!("write: {e:?}"))?;
        let err = resolve_counting(&[spec(&single)], &opts)
            .err()
            .ok_or("refused")?;
        assert!(
            format!("{err:#}").contains("names a file directly"),
            "{err:#}"
        );
        Ok(())
    }

    /// An archive with nothing readable in it, named on its own, is an error
    /// naming why, not an empty analysis.
    #[test]
    fn an_archive_with_no_capture_in_it_fails_the_run() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = root.path().join("docs.tar");
        std::fs::write(&path, tar_of(&[("README", b"nothing to see")]))
            .map_err(|e| format!("write: {e:?}"))?;
        let err = resolve_counting(&[spec(&path)], &ResolveOptions::default())
            .err()
            .ok_or("nothing readable")?;
        assert!(
            format!("{err:#}").contains("no readable capture"),
            "{err:#}"
        );
        Ok(())
    }

    /// Readers name a member by its label, not by the file it was extracted
    /// to, for as long as the set that extracted it is alive.
    #[test]
    fn readers_see_the_member_label_while_the_set_lives() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = root.path().join("a.tar");
        std::fs::write(&path, tar_of(&[("m.pcap", &pcap_at(1_000, b"m"))]))
            .map_err(|e| format!("write: {e:?}"))?;
        let set = resolve_set(&[spec(&path)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        let member = set.inputs[0].path.clone();
        let label = format!("{}/m.pcap", path.display());
        assert_eq!(crate::capture::archive::source_name(&member), label);
        drop(set);
        assert!(!member.exists(), "the extracted member outlived its set");
        assert_eq!(
            crate::capture::archive::source_name(&member),
            member.display().to_string()
        );
        Ok(())
    }

    /// A compressed format sipnab does not unwrap, named directly, is refused
    /// with its name rather than libpcap's "unknown file format".
    #[test]
    fn an_unsupported_wrapper_is_named_in_the_refusal() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = root.path().join("cap.pcap.zst");
        std::fs::write(&path, [0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0])
            .map_err(|e| format!("write: {e:?}"))?;
        let err = resolve_counting(&[spec(&path)], &ResolveOptions::default())
            .err()
            .ok_or("refused")?;
        assert!(format!("{err:#}").contains("Zstandard"), "{err:#}");
        Ok(())
    }

    /// A glob matching nothing is an error rather than an empty analysis.
    #[test]
    fn a_glob_matching_nothing_is_an_error() -> Result<(), TestError> {
        let pattern = format!("{}/definitely-no-such-*.pcap", samples().display());
        let err = resolve(&[pattern], &ResolveOptions::default())
            .err()
            .ok_or("must fail")?;
        assert!(format!("{err:#}").contains("matched no files"));
        Ok(())
    }

    /// A glob whose every match the `--input-name` filter left out fails
    /// naming that filter, so the operator sees which of the two narrowed the
    /// set to nothing.
    #[test]
    fn a_glob_the_name_filter_empties_names_the_filter() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(dir.path().join("a.pcap"), pcap_at(1_000, b"a"))
            .map_err(|e| format!("write: {e:?}"))?;
        let opts = ResolveOptions {
            name_glob: Some("keep-*".to_string()),
            ..Default::default()
        };
        let pattern = format!("{}/*.pcap", dir.path().display());
        let err = resolve(std::slice::from_ref(&pattern), &opts)
            .err()
            .ok_or("must fail")?;
        assert!(
            format!("{err:#}")
                .contains(&format!("glob '{pattern}' matched no files named 'keep-*'")),
            "{err:#}"
        );
        Ok(())
    }

    /// A capture reached through a symlink inside a directory must be read.
    ///
    /// Capture directories commonly symlink to storage. `follow_links(false)`
    /// keeps the symlink-loop protection, but it also makes walkdir report the
    /// LINK's own type, so classifying with `entry.file_type().is_file()`
    /// dropped every symlinked capture with nothing said. The glob branch has
    /// always classified with `path.is_file()`, which follows; the two must
    /// agree.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_capture_in_a_directory_is_not_dropped() -> Result<(), TestError> {
        let store = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let view = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let real = store.path().join("real.pcap");
        std::fs::copy(samples().join("sip-rtp-g711.pcap"), &real)
            .map_err(|e| format!("copy: {e:?}"))?;
        std::os::unix::fs::symlink(&real, view.path().join("link.pcap"))
            .map_err(|e| format!("symlink: {e:?}"))?;

        let out = resolve(&[spec(view.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(
            out.len(),
            1,
            "a symlinked capture is a capture; it must not vanish because \
             walkdir reported the link's own type: {out:?}"
        );
        Ok(())
    }

    /// The same, one level up: `-I` given a symlink that IS the capture
    /// directory.
    #[cfg(unix)]
    #[test]
    fn a_capture_directory_reached_through_a_symlink_resolves() -> Result<(), TestError> {
        let store = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let outer = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            store.path().join("real.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        let link = outer.path().join("latest");
        std::os::unix::fs::symlink(store.path(), &link).map_err(|e| format!("symlink: {e:?}"))?;

        let out = resolve(&[spec(&link)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(
            out.len(),
            1,
            "'-I latest' where latest -> /storage: {out:?}"
        );
        Ok(())
    }

    /// An explicitly named unreadable file stays an error even when the same
    /// file was already reached by expanding a directory under a different
    /// spelling.
    ///
    /// The dedup set is keyed on the CANONICAL path; the explicit-flag upgrade
    /// used to search the candidate list by raw `PathBuf`. Two spellings of one
    /// file therefore deduped but failed to upgrade, and the file the operator
    /// named was skipped with a warning instead of failing the run — exactly
    /// backwards from the contract in the module docs.
    #[test]
    fn an_explicitly_named_file_reached_by_another_spelling_still_fails_loudly()
    -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::create_dir(root.path().join("sub")).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("good.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("c07-sip-r2.cap"),
            root.path().join("bad.cap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;

        // Same file, different spelling: `<root>/sub/../bad.cap` is not equal
        // to `<root>/bad.cap` as a `Path` (`..` is a component), but both
        // canonicalize to the same file.
        let spelled = root.path().join("sub").join("..").join("bad.cap");
        assert_ne!(
            spelled.as_path(),
            root.path().join("bad.cap").as_path(),
            "the two spellings must differ as Paths or this test proves nothing"
        );

        let err = resolve(
            &[spec(root.path()), spec(&spelled)],
            &ResolveOptions::default(),
        )
        .err()
        .ok_or("an explicitly named unreadable capture must fail the run")?;
        assert!(
            format!("{err:#}").contains("cannot read capture"),
            "got {err:#}"
        );
        Ok(())
    }

    /// Two captures starting 100 microseconds apart are the same instant.
    ///
    /// The old test was `(b - a).abs() < f64::EPSILON` — an ABSOLUTE epsilon of
    /// 2.2e-16 applied to epoch seconds of magnitude 1.5e9, where one ULP is
    /// ~2.4e-7. It degenerated to exact bit equality, so the check never fired
    /// on anything a real pair of captures produces.
    #[test]
    fn two_captures_starting_microseconds_apart_are_the_same_instant() {
        let at = |t: f64| ResolvedInput {
            label: None,
            path: PathBuf::from(format!("cap-{t}")),
            first_packet: Some(t),
        };
        let set = [at(1_767_225_600.0), at(1_767_225_600.000_1)];
        assert_eq!(
            same_instant_pairs(&set),
            vec![(0, 1)],
            "two captures of the same traffic on two interfaces start within \
             the host's timestamping jitter, not on the same bit pattern"
        );
    }

    /// A ring buffer handing over cleanly is not an overlap.
    ///
    /// The tolerance has to be far below the gap between consecutive members of
    /// a real `tcpdump -C -W` set, which is seconds to minutes.
    #[test]
    fn a_clean_ring_buffer_handover_is_not_the_same_instant() {
        let at = |t: f64| ResolvedInput {
            label: None,
            path: PathBuf::from(format!("cap-{t}")),
            first_packet: Some(t),
        };
        let set = [
            at(1_767_225_600.0),
            at(1_767_225_635.5),
            at(1_767_225_671.25),
        ];
        assert!(
            same_instant_pairs(&set).is_empty(),
            "35 seconds apart is a handover, not a duplicate capture"
        );
    }

    /// `--input-name` applies to files discovered by a GLOB, not only to files
    /// discovered in a directory.
    ///
    /// It used to be read in exactly one place, `expand_dir`, so
    /// `-I '/caps/*.pcap' --input-name 'keep-*'` was accepted by clap and did
    /// nothing: the operator believes they filtered and did not.
    #[test]
    fn the_name_glob_applies_to_a_glob_spec() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            dir.path().join("keep-me.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-register.pcap"),
            dir.path().join("skip-me.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;

        let opts = ResolveOptions {
            name_glob: Some("keep-*".to_string()),
            ..Default::default()
        };
        let (out, tally) = resolve_counting(&[format!("{}/*.pcap", dir.path().display())], &opts)
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "the filter must narrow a glob too: {out:?}");
        assert!(out[0].path.ends_with("keep-me.pcap"), "{out:?}");
        assert_eq!(
            tally.filtered_out, 1,
            "the glob branch has its own copy of the filter, so it needs its \
             own accounting: {tally:?}"
        );
        Ok(())
    }

    /// `--input-name` against a directly named file is a contradiction, and it
    /// is reported rather than resolved either way.
    ///
    /// Dropping the file would lose a capture the operator named; ignoring the
    /// pattern would leave them believing they filtered. Both are silent, so
    /// neither is allowed.
    #[test]
    fn the_name_glob_cannot_silently_ignore_an_explicitly_named_file() -> Result<(), TestError> {
        let f = samples().join("sip-rtp-g711.pcap");
        let opts = ResolveOptions {
            name_glob: Some("tg.pcap*".to_string()),
            ..Default::default()
        };
        let err = resolve(&[spec(&f)], &opts)
            .err()
            .ok_or("the combination must be refused")?;
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--input-name") && msg.contains("tg.pcap*"),
            "the error must name the pattern that does not match: {msg}"
        );
        Ok(())
    }

    /// A glob matching DIRECTORIES expands them instead of dropping them.
    ///
    /// `-I '/caps/*'` over a tree of per-host subdirectories used to yield
    /// nothing and say nothing, because the glob branch kept only
    /// `path.is_file()`.
    #[test]
    fn a_glob_matching_directories_expands_them() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for (sub, sample) in [
            ("host-a", "sip-rtp-g711.pcap"),
            ("host-b", "sip-register.pcap"),
        ] {
            let dir = root.path().join(sub);
            std::fs::create_dir(&dir).map_err(|e| format!("mkdir: {e:?}"))?;
            std::fs::copy(samples().join(sample), dir.join("cap.pcap"))
                .map_err(|e| format!("copy: {e:?}"))?;
        }

        let out = resolve(
            &[format!("{}/*", root.path().display())],
            &ResolveOptions::default(),
        )
        .map_err(|e| {
            format!("a glob over per-host directories must resolve their captures: {e:?}")
        })?;
        assert_eq!(out.len(), 2, "both subdirectories must contribute: {out:?}");
        Ok(())
    }

    /// An entry the walk lists but whose path cannot be used is unreachable,
    /// not "not a file", and a directory of them is not walked further.
    ///
    /// walkdir 3 lists a directory's entries through its descriptor, so a
    /// directory that may be read but not searched (mode 0644), or a path
    /// longer than PATH_MAX, still yields names; the capture is opened by its
    /// path, which fails. `Path::is_file` turned that failure into `false`,
    /// and each such entry was named as a fifo, socket or device node.
    #[cfg(unix)]
    #[test]
    fn an_entry_whose_path_cannot_be_used_is_counted_unreachable() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("top.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        let listed = root.path().join("listed");
        std::fs::create_dir_all(listed.join("inner")).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::copy(samples().join("sip-register.pcap"), listed.join("a.pcap"))
            .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-register.pcap"),
            listed.join("inner").join("b.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::set_permissions(&listed, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod: {e:?}"))?;
        // Root searches any directory, so the case does not arise for it.
        let searchable_anyway = std::fs::metadata(listed.join("a.pcap")).is_ok();

        let out = resolve_counting(
            &[spec(root.path())],
            &ResolveOptions {
                recursive: true,
                ..Default::default()
            },
        );
        std::fs::set_permissions(&listed, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;

        let (out, tally) = out.map_err(|e| format!("resolve: {e:?}"))?;
        if searchable_anyway {
            // not a prerequisite: root searches any directory, so there is no unusable path to count
            return Ok(());
        }
        assert_eq!(out.len(), 1, "only top.pcap is readable: {out:?}");
        assert_eq!(
            (tally.unreachable, tally.unusable),
            (2, 0),
            "listed/a.pcap and listed/inner are unreachable, nothing is \
             'not a file', and listed/inner is not walked: {tally:?}"
        );
        Ok(())
    }

    /// An unreadable subdirectory must not take the readable files with it.
    ///
    /// The walk used to `filter_map(Result::ok)`, so a permission-denied
    /// subdirectory yielded fewer files with nothing said. The files that ARE
    /// readable still resolve; the warning is asserted end to end in
    /// `tests/multi_input_test.rs`, where the operator would actually see it.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_subdirectory_does_not_hide_the_readable_files() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("top.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        let locked = root.path().join("locked");
        std::fs::create_dir(&locked).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-register.pcap"),
            locked.join("buried.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .map_err(|e| format!("chmod: {e:?}"))?;

        let out = resolve_counting(
            &[spec(root.path())],
            &ResolveOptions {
                recursive: true,
                ..Default::default()
            },
        );
        // Restore before asserting so a failure still leaves a removable dir.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod: {e:?}"))?;

        let (out, tally) = out.map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(
            out.len(),
            1,
            "the readable file must still resolve: {out:?}"
        );
        assert!(
            tally.unreachable > 0,
            "a directory the walk could not read is missing capture, and the \
             count is what tells the reader the set is short: {tally:?}"
        );
        assert!(tally.lossy(), "{tally:?}");
        Ok(())
    }

    /// A symlinked directory is never followed, and that is counted separately.
    ///
    /// It is the one directory `--recursive` does not reach — following it is
    /// what risks the `latest -> .` loop — so an operator who asked to recurse
    /// has to be told which directory the request did not apply to.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_under_recursive_is_counted_separately() -> Result<(), TestError> {
        let store = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("top.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-register.pcap"),
            store.path().join("buried.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::os::unix::fs::symlink(store.path(), root.path().join("elsewhere"))
            .map_err(|e| format!("symlink: {e:?}"))?;

        let (out, tally) = resolve_counting(
            &[spec(root.path())],
            &ResolveOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "the link is not followed: {out:?}");
        assert_eq!(
            tally.link_to_dir, 1,
            "--recursive was asked for and one directory did not get it; that \
             is not the same fact as recursion being off: {tally:?}"
        );
        assert_eq!(
            tally.not_descended, 0,
            "recursion IS on, so this is not the recursion-is-off case: {tally:?}"
        );
        Ok(())
    }

    /// Lay out `root/top.pcap` and `root/archive/buried.pcap`.
    fn dir_with_a_buried_capture(root: &Path) -> Result<(), TestError> {
        let sub = root.join("archive");
        std::fs::create_dir(&sub).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::copy(samples().join("sip-rtp-g711.pcap"), root.join("top.pcap"))
            .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(samples().join("sip-register.pcap"), sub.join("buried.pcap"))
            .map_err(|e| format!("copy: {e:?}"))?;
        Ok(())
    }

    /// A subdirectory the walk declined to enter is COUNTED.
    ///
    /// This is the silence the tally exists for, and it is the one that shows
    /// up on real capture trees rather than on fixtures. `-I` at a directory
    /// holding 15 captures beside three subdirectories of 122 more resolved to
    /// 15 and said only "Reading 15 capture files" — a line that reads exactly
    /// the same when the directory really does hold 15 and nothing else.
    /// Recursion staying opt-in is right; being unable to tell the two
    /// directories apart is not.
    #[test]
    fn a_subdirectory_the_walk_did_not_enter_is_counted() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        dir_with_a_buried_capture(root.path())?;

        let (out, tally) = resolve_counting(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "recursion is opt-in and stays so: {out:?}");
        assert_eq!(
            tally.not_descended, 1,
            "the subdirectory holding a capture must be counted, not merely \
             left out: {tally:?}"
        );
        assert!(
            tally.lossy(),
            "nobody typed --recursive=false; the default chose it, so the \
             capture missing from this run is a loss the reader must be told \
             about: {tally:?}"
        );
        Ok(())
    }

    /// …and is NOT counted when `--recursive` did enter it.
    ///
    /// The counter has to distinguish "not read" from "read", or the warning
    /// fires on every recursive run and stops meaning anything.
    #[test]
    fn a_descended_subdirectory_is_not_counted_as_dropped() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        dir_with_a_buried_capture(root.path())?;

        let (out, tally) = resolve_counting(
            &[spec(root.path())],
            &ResolveOptions {
                recursive: true,
                ..Default::default()
            },
        )
        .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(
            out.len(),
            2,
            "--recursive reaches the subdirectory: {out:?}"
        );
        assert_eq!(
            tally.not_descended, 0,
            "a directory that WAS read is not a drop: {tally:?}"
        );
        assert!(!tally.dropped_any(), "nothing was left out: {tally:?}");
        Ok(())
    }

    /// The line the operator reads names the flag that would have read them.
    ///
    /// A count with no remedy beside it is a puzzle, not a disclosure.
    #[test]
    fn the_summary_names_the_flag_that_would_have_read_the_subdirectory() {
        let tally = ResolveTally {
            not_descended: 3,
            ..ResolveTally::default()
        };
        let line = tally.summary(15, false);
        assert!(
            line.contains("15") && line.contains('3') && line.contains("--recursive"),
            "the reader needs what was read, what was not, and the flag that \
             would change it: {line}"
        );
    }

    /// An entry that cannot hold a capture is counted and named.
    ///
    /// A fifo in a capture directory is not exotic — a live `tcpdump | ...`
    /// pipeline leaves one — and `path.is_file()` is false for it, so it left
    /// the set through the one branch that said nothing at all.
    #[cfg(unix)]
    #[test]
    fn an_entry_that_is_not_a_file_is_counted() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("real.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        let fifo = root.path().join("live.pcap");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map_err(|e| format!("run mkfifo: {e:?}"))?;
        assert!(status.success(), "mkfifo failed");

        let (out, tally) = resolve_counting(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "the real capture still resolves: {out:?}");
        assert_eq!(
            tally.unusable, 1,
            "a fifo named like a capture must be accounted for, not dropped \
             through the silent branch: {tally:?}"
        );
        Ok(())
    }

    /// What `--input-name` excluded is counted, and is not called a loss.
    ///
    /// The operator typed the filter, so this is data declined rather than data
    /// missing — but the count still reconciles the set against the directory.
    #[test]
    fn what_the_name_pattern_excluded_is_counted_but_not_a_loss() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("keep-me.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-register.pcap"),
            root.path().join("drop-me.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;

        let opts = ResolveOptions {
            name_glob: Some("keep-*".to_string()),
            ..Default::default()
        };
        let (out, tally) =
            resolve_counting(&[spec(root.path())], &opts).map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(tally.filtered_out, 1, "{tally:?}");
        assert!(
            tally.dropped_any() && !tally.lossy(),
            "a filter the operator typed is reported, not warned about: {tally:?}"
        );
        Ok(())
    }

    /// A path reached twice is read once, and the collapse is counted.
    #[test]
    fn a_path_reached_twice_is_counted_as_a_duplicate() -> Result<(), TestError> {
        let a = samples().join("sip-rtp-g711.pcap");
        let (out, tally) = resolve_counting(&[spec(&a), spec(&a)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(
            tally.duplicates, 1,
            "two -I arguments produced one file, and the arithmetic has to \
             close: {tally:?}"
        );
        assert!(!tally.lossy(), "nothing was lost: {tally:?}");
        Ok(())
    }

    /// A discovered file that will not open as a capture is counted.
    #[test]
    fn a_discovered_file_that_is_not_a_capture_is_counted() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::copy(
            samples().join("sip-rtp-g711.pcap"),
            root.path().join("good.pcap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;
        std::fs::copy(
            samples().join("c07-sip-r2.cap"),
            root.path().join("netmon.cap"),
        )
        .map_err(|e| format!("copy: {e:?}"))?;

        let (out, tally) = resolve_counting(&[spec(root.path())], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(
            tally.unreadable, 1,
            "the NetMon capture libpcap cannot open must appear in the \
             accounting, not only in a passing warning: {tally:?}"
        );
        assert!(tally.lossy(), "{tally:?}");
        Ok(())
    }

    /// A clean run says nothing, so the line means something when it appears.
    #[test]
    fn a_run_that_dropped_nothing_reports_nothing() -> Result<(), TestError> {
        let f = samples().join("sip-rtp-g711.pcap");
        let (out, tally) = resolve_counting(&[spec(&f)], &ResolveOptions::default())
            .map_err(|e| format!("resolve: {e:?}"))?;
        assert_eq!(out.len(), 1);
        assert!(
            !tally.dropped_any(),
            "a single named file drops nothing, and a line on every run is a \
             line nobody reads: {tally:?}"
        );
        Ok(())
    }

    /// A directory of nothing but subdirectories says where the captures are.
    ///
    /// A per-host or per-day capture tree has exactly this shape, and
    /// "no files in '/pcaps'" reads as "that directory is empty" when 122
    /// captures sit one level down.
    #[test]
    fn a_directory_of_only_subdirectories_says_the_captures_are_deeper() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let sub = root.path().join("host-a");
        std::fs::create_dir(&sub).map_err(|e| format!("mkdir: {e:?}"))?;
        std::fs::copy(samples().join("sip-rtp-g711.pcap"), sub.join("cap.pcap"))
            .map_err(|e| format!("copy: {e:?}"))?;

        let err = resolve(&[spec(root.path())], &ResolveOptions::default())
            .err()
            .ok_or("must fail")?;
        let msg = format!("{err:#}");
        assert!(
            msg.contains("not descended") && msg.contains("--recursive"),
            "an empty-looking directory with captures one level down must say \
             so: {msg}"
        );
        Ok(())
    }

    /// A directory holding no capture at all is an error, not silence.
    #[test]
    fn a_directory_with_no_captures_is_an_error() -> Result<(), TestError> {
        let root = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(root.path().join("README.md"), "not a capture")
            .map_err(|e| format!("write: {e:?}"))?;
        let err = resolve(&[spec(root.path())], &ResolveOptions::default())
            .err()
            .ok_or("must fail")?;
        assert!(
            format!("{err:#}").contains("no readable capture"),
            "got {err:#}"
        );
        Ok(())
    }
}
