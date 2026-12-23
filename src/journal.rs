// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The operations journal: what sipnab did to other systems, kept across runs.
//!
//! sipnab journals each operation it performs on another system (the first is
//! asking TFPS to ban or unban an address) so that a restarted sipnab knows
//! what it had done, what was still in flight, and which limits it had spent.
//! The design is the approved spec "sipnab Operations Journal" (2026-09-28);
//! this module is the file itself, and callers decide what to write.
//!
//! # The file
//!
//! A directory, mode 0700, holding segments `journal-000001.jsonl`,
//! `journal-000002.jsonl`, … mode 0600. One JSON object per line. Every line
//! carries an envelope: `v` (the format version), `seq` (continuous across
//! runs and segments), `ts` (UTC), `run`, `kind`, and `prev`, the SHA-256 of
//! the previous line's bytes. Editing, removing or reordering a record breaks
//! every link after it, and [`Journal::open`] refuses the journal and names
//! the record where the chain breaks. The chain detects accident and partial
//! tampering; whoever can rewrite the directory as root can also write a new,
//! valid chain.
//!
//! # Durability
//!
//! [`Journal::append`] returns only after the line is written and
//! `fdatasync`ed, unlike the audit files, which deliberately do not sync. A
//! caller that writes an intent before acting can therefore rely on the intent
//! being on disk when the action starts. A crash during a write leaves at most
//! a torn final line; its sync never returned, so nothing it described was
//! done, and [`Journal::open`] discards it and records that it did.
//!
//! # One writer
//!
//! The directory holds a lock file, locked for the life of a [`Journal`]. A
//! second sipnab pointed at the same journal is refused rather than allowed to
//! interleave records.
//!
//! # Files
//!
//! Every file is opened inside the directory through no link, and must be a
//! regular file with one name that belongs to the directory's owner, to root
//! or to this process. Only a file this process has just created is given the
//! directory's owner.
//!
//! # Size
//!
//! A segment closes at [`JournalLimits::segment_bytes`]; the next one opens
//! with a `checkpoint` record carrying the state still in force, so closed
//! segments older than the retention window can be deleted without losing
//! anything. After pruning, the chain starts at the first remaining
//! checkpoint.

pub mod ledger;

use std::fs::File;
use std::io::{Read as _, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::Digest;

use crate::no_links::{self, Access};

/// The record format version this build writes and reads.
pub const VERSION: u64 = 1;

/// Envelope fields a body may not set.
const ENVELOPE: [&str; 6] = ["v", "seq", "ts", "run", "kind", "prev"];

/// The kind of the record [`Journal::open`] writes after discarding a torn line.
pub const TORN_TAIL_KIND: &str = "torn_tail_discarded";

/// The kind that opens every segment after the first.
pub const CHECKPOINT_KIND: &str = "checkpoint";

/// Size and retention bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalLimits {
    /// A segment closes once it reaches this many bytes.
    pub segment_bytes: u64,
    /// Closed segments older than this are deleted by [`Journal::prune`].
    pub retention: Duration,
}

impl Default for JournalLimits {
    /// 16 MiB segments, 90 days of closed segments.
    fn default() -> Self {
        Self {
            segment_bytes: 16 * 1024 * 1024,
            retention: Duration::from_secs(90 * 86_400),
        }
    }
}

/// One record read back from the journal.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// Position in the journal, continuous across runs.
    pub seq: u64,
    /// When it was written, UTC, RFC 3339.
    pub ts: String,
    /// The run that wrote it.
    pub run: String,
    /// What it records.
    pub kind: String,
    /// Every field outside the envelope.
    pub body: serde_json::Value,
}

/// What [`Journal::open`] read back.
#[derive(Debug, Default)]
pub struct Recovered {
    /// Every intact record, in order.
    pub records: Vec<Record>,
    /// Bytes of a torn final line that were discarded; `0` when there was none.
    pub torn_bytes: usize,
}

/// Why the journal could not be opened or written.
#[derive(Debug)]
pub enum JournalError {
    /// A filesystem operation failed; the message names the path.
    Io(String),
    /// Another process holds this journal.
    Locked(PathBuf),
    /// There is no journal here: sipnab has recorded nothing in this
    /// directory.
    Absent(PathBuf),
    /// The chain is broken: a record was edited, removed or reordered.
    Broken {
        /// The segment holding the record where the break shows.
        segment: PathBuf,
        /// The sequence number where it shows.
        seq: u64,
        /// What does not match.
        why: String,
    },
    /// A body tried to set an envelope field.
    ReservedField(String),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "{m}"),
            Self::Absent(d) => write!(
                f,
                "there is no journal at {}: sipnab has recorded no action there",
                d.display()
            ),
            Self::Locked(d) => write!(
                f,
                "the journal at {} is in use by another sipnab; two writers would interleave records",
                d.display()
            ),
            Self::Broken { segment, seq, why } => write!(
                f,
                "the journal is damaged at record {seq} in {}: {why}. Actions stay off until \
                 an operator has looked; everything that only reads keeps working",
                segment.display()
            ),
            Self::ReservedField(k) => {
                write!(
                    f,
                    "a journal record body may not set the envelope field {k:?}"
                )
            }
        }
    }
}

impl std::error::Error for JournalError {}

/// An I/O failure, naming what was being done and to which path.
fn io(what: &str, path: &Path, e: std::io::Error) -> JournalError {
    JournalError::Io(format!("{what} {}: {e}", path.display()))
}

/// What [`Journal::append`] writes a record to and syncs: the segment file,
/// or, in a unit test, a recorder of the calls it receives.
trait Segment: Write + Send + Sync + std::fmt::Debug {
    /// Flush the written bytes to the device, as [`File::sync_data`] does.
    fn sync_data(&mut self) -> std::io::Result<()>;

    /// Cut the segment to `len` bytes, as [`File::set_len`] does.
    fn cut(&mut self, len: u64) -> std::io::Result<()>;
}

impl Segment for File {
    fn sync_data(&mut self) -> std::io::Result<()> {
        File::sync_data(self)
    }

    fn cut(&mut self, len: u64) -> std::io::Result<()> {
        self.set_len(len)
    }
}

/// An open, locked journal.
#[derive(Debug)]
pub struct Journal {
    /// The journal directory.
    dir: PathBuf,
    /// Held for the lock's lifetime; dropping it releases the journal.
    _lock: File,
    /// The open segment, appended to.
    file: Box<dyn Segment>,
    /// Its path.
    segment: PathBuf,
    /// Its number.
    segment_no: u64,
    /// The length in bytes of its records whose append succeeded.
    segment_len: u64,
    /// Whether a failed append left bytes that could not be cut off again.
    unusable: bool,
    /// The sequence number of the last record written.
    seq: u64,
    /// The hash of the last line written, chained into the next.
    prev: Option<String>,
    /// This run's identity.
    run: String,
    /// When a segment is full and how many to keep.
    limits: JournalLimits,
}

impl Journal {
    /// Open the journal in `dir` for run `run`, with the shipped limits.
    ///
    /// # Errors
    ///
    /// See [`Self::open_with`].
    pub fn open(dir: &Path, run: &str) -> Result<(Self, Recovered), JournalError> {
        Self::open_with(dir, run, JournalLimits::default())
    }

    /// Open, lock and verify the journal in `dir`, creating it if absent.
    ///
    /// # Errors
    ///
    /// [`JournalError::Locked`] when another process holds it,
    /// [`JournalError::Broken`] when the chain does not verify, and
    /// [`JournalError::Io`] for anything the filesystem refuses.
    pub fn open_with(
        dir: &Path,
        run: &str,
        limits: JournalLimits,
    ) -> Result<(Self, Recovered), JournalError> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| io("creating", dir, e))?;
        let named = dir;
        let (dir, owner) = resolve(named)?;
        let dir = dir.as_path();
        let lock_path = dir.join(".lock");
        let lock = open_or_create(&lock_path, Access::Update, owner)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(JournalError::Locked(named.to_path_buf()));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(io("locking", &lock_path, e)),
        }

        let mut segments = list_segments(dir)?;
        // A run that ended between making a segment and its checkpoint left
        // it empty or with part of a line: it holds no record, and the next
        // rotation makes it again.
        if let [.., _, (_, last)] = segments.as_slice()
            && holds_no_record(last, owner)?
        {
            std::fs::remove_file(last).map_err(|e| io("removing", last, e))?;
            segments.pop();
        }
        let (recovered, prev, next_seq) = read_segments(&segments, owner, true)?;

        let (segment_no, segment) = match segments.last() {
            Some((n, p)) => (*n, p.clone()),
            None => (1, segment_path(dir, 1)),
        };
        let file = if segments.is_empty() {
            create_segment(&segment, owner)?
        } else {
            open_plain(&segment, Access::Append, owner)?
        };
        if segments.is_empty() {
            sync_dir(dir)?;
        }
        let segment_len = file
            .metadata()
            .map_err(|e| io("reading the size of", &segment, e))?
            .len();
        let torn = recovered.torn_bytes;
        let mut journal = Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            file: Box::new(file),
            segment,
            segment_no,
            segment_len,
            unusable: false,
            seq: next_seq.map_or(0, |n| n - 1),
            prev,
            run: run.to_string(),
            limits,
        };
        if torn > 0 {
            journal.append(TORN_TAIL_KIND, serde_json::json!({ "bytes": torn }))?;
        }
        Ok((journal, recovered))
    }

    /// Read and verify the journal in `dir` without locking it or changing
    /// it, for looking at while a sipnab holds it. A torn last line is left
    /// for its writer and counted in [`Recovered::torn_bytes`].
    ///
    /// # Errors
    ///
    /// [`JournalError::Absent`] when there is no journal in `dir`,
    /// [`JournalError::Broken`] when the chain does not verify, and
    /// [`JournalError::Io`] for anything the filesystem refuses.
    pub fn read(dir: &Path) -> Result<Recovered, JournalError> {
        if !dir.is_dir() {
            return Err(JournalError::Absent(dir.to_path_buf()));
        }
        let (resolved, owner) = resolve(dir)?;
        let segments = list_segments(&resolved)?;
        if segments.is_empty() {
            return Err(JournalError::Absent(dir.to_path_buf()));
        }
        read_segments(&segments, owner, false).map(|(recovered, _, _)| recovered)
    }

    /// Append one record and return its sequence number, once it is on disk.
    ///
    /// # Errors
    ///
    /// [`JournalError::ReservedField`] when `body` sets an envelope field or is
    /// not an object, and [`JournalError::Io`] when the write or the sync
    /// fails. A caller that cannot journal an intent must not act on it.
    ///
    /// A record that failed is cut off the segment again, so that the next
    /// one follows the last that succeeded. When that fails too, every later
    /// append of this run is refused.
    pub fn append(&mut self, kind: &str, body: serde_json::Value) -> Result<u64, JournalError> {
        let serde_json::Value::Object(fields) = body else {
            return Err(JournalError::ReservedField("(not an object)".to_string()));
        };
        if let Some(k) = ENVELOPE.iter().find(|k| fields.contains_key(**k)) {
            return Err(JournalError::ReservedField((*k).to_string()));
        }
        if self.unusable {
            return Err(self.records_nothing_more());
        }
        let seq = self.seq + 1;
        let mut record = serde_json::Map::new();
        record.insert("v".into(), VERSION.into());
        record.insert("seq".into(), seq.into());
        record.insert(
            "ts".into(),
            chrono::Utc::now()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                .into(),
        );
        record.insert("run".into(), self.run.clone().into());
        record.insert("kind".into(), kind.into());
        record.extend(fields);
        if let Some(prev) = &self.prev {
            record.insert("prev".into(), prev.clone().into());
        }
        let line = serde_json::to_string(&record)
            .map_err(|e| JournalError::Io(format!("encoding a journal record: {e}")))?;
        let mut bytes = line.clone().into_bytes();
        bytes.push(b'\n');
        let written = self
            .file
            .write_all(&bytes)
            .map_err(|e| io("writing", &self.segment, e))
            .and_then(|()| {
                self.file
                    .sync_data()
                    .map_err(|e| io("syncing", &self.segment, e))
            });
        if let Err(e) = written {
            let cut = self
                .file
                .cut(self.segment_len)
                .and_then(|()| self.file.sync_data());
            self.unusable = cut.is_err();
            return Err(e);
        }
        self.seq = seq;
        self.prev = Some(line_hash(line.as_bytes()));
        self.segment_len += bytes.len() as u64;
        Ok(seq)
    }

    /// The refusal of every write after a failed one that could not be undone.
    fn records_nothing_more(&self) -> JournalError {
        JournalError::Io(format!(
            "writing {}: an earlier record could not be written or cut off again, so this run \
             records nothing more; free the disk or repair it, then restart sipnab",
            self.segment.display()
        ))
    }

    /// Delete the closed segments past the retention window, as
    /// [`Self::prune`] does, in the directory this journal was opened in.
    ///
    /// # Errors
    ///
    /// See [`Self::prune`].
    pub fn prune_closed(&self) -> Result<usize, JournalError> {
        let meta = std::fs::symlink_metadata(&self.dir).map_err(|e| io("opening", &self.dir, e))?;
        if !meta.is_dir() {
            return Err(JournalError::Io(format!(
                "opening {}: no longer a directory",
                self.dir.display()
            )));
        }
        prune_in(&self.dir, self.limits.retention)
    }

    /// Whether the current segment has reached its size bound.
    #[must_use]
    pub fn segment_full(&self) -> bool {
        self.segment_len >= self.limits.segment_bytes
    }

    /// Close the current segment and open the next, starting it with a
    /// `checkpoint` record carrying `state`: everything still in force, so the
    /// closed segments can later be pruned without losing it.
    ///
    /// # Errors
    ///
    /// [`JournalError::Io`] when the new segment cannot be created or written.
    pub fn roll_over(&mut self, state: serde_json::Value) -> Result<u64, JournalError> {
        if self.unusable {
            return Err(self.records_nothing_more());
        }
        let no = self.segment_no + 1;
        let path = segment_path(&self.dir, no);
        let owner = resolve(&self.dir)?.1;
        let next = create_segment(&path, owner)?;
        // Durable before it is used: until then the old segment stays the
        // one written, and a next try finds the number free.
        if let Err(e) = sync_dir(&self.dir) {
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
        self.file = Box::new(next);
        self.segment = path;
        self.segment_no = no;
        self.segment_len = 0;
        let checkpoint = self.append(CHECKPOINT_KIND, serde_json::json!({ "state": state }));
        // A segment must open with its checkpoint, or the journal no longer
        // verifies once the ones before it are pruned.
        self.unusable |= checkpoint.is_err();
        checkpoint
    }

    /// Delete closed segments whose last write is older than `keep`, oldest
    /// first, stopping at the first one inside the window. The current segment
    /// is never deleted, and every segment after the first opens with a
    /// checkpoint, so what remains still verifies. Returns how many were deleted.
    ///
    /// # Errors
    ///
    /// [`JournalError::Io`] naming the first segment that could not be read
    /// or deleted.
    pub fn prune(dir: &Path, keep: Duration) -> Result<usize, JournalError> {
        prune_in(&resolve(dir)?.0, keep)
    }

    /// The segment being written.
    #[must_use]
    pub fn segment_path(&self) -> &Path {
        &self.segment
    }

    /// The limits this journal was opened with.
    #[must_use]
    pub fn limits(&self) -> JournalLimits {
        self.limits
    }
}

/// [`Journal::prune`] in `dir`, a path with its links resolved.
fn prune_in(dir: &Path, keep: Duration) -> Result<usize, JournalError> {
    let segments = list_segments(dir)?;
    let now = std::time::SystemTime::now();
    let mut removed = 0;
    for (_, path) in segments.iter().take(segments.len().saturating_sub(1)) {
        let modified = std::fs::symlink_metadata(path)
            .and_then(|m| m.modified())
            .map_err(|e| io("reading the age of", path, e))?;
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age < keep {
            break;
        }
        std::fs::remove_file(path).map_err(|e| io("removing", path, e))?;
        removed += 1;
    }
    if removed > 0 {
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// Read and verify `segments` in order. A torn last line is counted; with
/// `repair` it is also cut off the file, which only the lock holder may do.
/// Returns the records, the last line's hash and the next sequence number.
fn read_segments(
    segments: &[(u64, PathBuf)],
    owner: Owner,
    repair: bool,
) -> Result<(Recovered, Option<String>, Option<u64>), JournalError> {
    let mut recovered = Recovered::default();
    let mut prev: Option<String> = None;
    let mut next_seq: Option<u64> = None;
    let last = segments.len().saturating_sub(1);
    for (i, (_, path)) in segments.iter().enumerate() {
        let mut bytes = Vec::new();
        open_plain(path, Access::Read, owner)?
            .read_to_end(&mut bytes)
            .map_err(|e| io("reading", path, e))?;
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = bytes[offset..].iter().position(|b| *b == b'\n');
            let line_end = end.map(|n| offset + n);
            let raw = &bytes[offset..line_end.unwrap_or(bytes.len())];
            let parsed = std::str::from_utf8(raw)
                .ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok());
            let is_final_line = i == last && line_end.is_none_or(|e| e + 1 >= bytes.len());
            let Some(value) = parsed.filter(|_| line_end.is_some()) else {
                if is_final_line {
                    // A torn final line: its sync never returned, or a
                    // live writer is still writing it.
                    recovered.torn_bytes = bytes.len() - offset;
                    if !repair {
                        break;
                    }
                    let f = open_plain(path, Access::Update, owner)?;
                    f.set_len(offset as u64)
                        .map_err(|e| io("truncating", path, e))?;
                    f.sync_all().map_err(|e| io("syncing", path, e))?;
                    break;
                }
                return Err(JournalError::Broken {
                    segment: path.clone(),
                    seq: next_seq.unwrap_or(0),
                    why: "a line is not a journal record".to_string(),
                });
            };
            let record = check_link(&value, prev.as_deref(), next_seq, path)?;
            next_seq = Some(record.seq + 1);
            prev = Some(line_hash(raw));
            recovered.records.push(record);
            offset = line_end.map_or(bytes.len(), |e| e + 1);
        }
    }
    Ok((recovered, prev, next_seq))
}

/// Check one record's envelope and its link to the record before it.
fn check_link(
    value: &serde_json::Value,
    prev: Option<&str>,
    expected_seq: Option<u64>,
    segment: &Path,
) -> Result<Record, JournalError> {
    let broken = |seq: u64, why: String| JournalError::Broken {
        segment: segment.to_path_buf(),
        seq,
        why,
    };
    let seq = value["seq"].as_u64().ok_or_else(|| {
        broken(
            expected_seq.unwrap_or(0),
            "a record has no sequence number".to_string(),
        )
    })?;
    if value["v"].as_u64() != Some(VERSION) {
        return Err(broken(
            seq,
            format!("unknown format version {}", value["v"]),
        ));
    }
    let kind = value["kind"].as_str().unwrap_or_default().to_string();
    match (expected_seq, prev) {
        (Some(expected), Some(prev)) => {
            if seq != expected {
                return Err(broken(
                    seq,
                    format!("expected record {expected}, found {seq}"),
                ));
            }
            if value["prev"].as_str() != Some(prev) {
                return Err(broken(
                    seq,
                    "it does not follow from the record before it".to_string(),
                ));
            }
        }
        // The first record read: the start of the journal, or, after pruning,
        // the checkpoint that opens the oldest remaining segment.
        _ => {
            if seq != 1 && kind != CHECKPOINT_KIND {
                return Err(broken(
                    seq,
                    "the oldest remaining record is neither the first nor a checkpoint".to_string(),
                ));
            }
        }
    }
    let mut body = value.as_object().cloned().unwrap_or_default();
    for k in ENVELOPE {
        body.remove(k);
    }
    Ok(Record {
        seq,
        ts: value["ts"].as_str().unwrap_or_default().to_string(),
        run: value["run"].as_str().unwrap_or_default().to_string(),
        kind,
        body: serde_json::Value::Object(body),
    })
}

/// A line's hash, as the next record's `prev` names it.
fn line_hash(line: &[u8]) -> String {
    let digest = sha2::Sha256::digest(line);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// The path of segment `no`.
fn segment_path(dir: &Path, no: u64) -> PathBuf {
    dir.join(format!("journal-{no:06}.jsonl"))
}

/// The segments in `dir`, by number.
fn list_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, JournalError> {
    let entries = std::fs::read_dir(dir).map_err(|e| io("listing", dir, e))?;
    let mut out: Vec<(u64, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let n = name.strip_prefix("journal-")?.strip_suffix(".jsonl")?;
            (n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()))
                .then(|| n.parse().ok().map(|n| (n, e.path())))
                .flatten()
        })
        .collect();
    out.sort();
    Ok(out)
}

/// Whether the segment at `path` ends before its first line does.
fn holds_no_record(path: &Path, owner: Owner) -> Result<bool, JournalError> {
    let mut bytes = Vec::new();
    open_plain(path, Access::Read, owner)?
        .read_to_end(&mut bytes)
        .map_err(|e| io("reading", path, e))?;
    Ok(!bytes.contains(&b'\n'))
}

/// A user and a group.
type Owner = (u32, u32);

/// The journal directory with every link in its path resolved, and its owner.
/// All files are then opened below that path through no link, so a directory
/// changed for a link afterwards fails the open.
fn resolve(dir: &Path) -> Result<(PathBuf, Owner), JournalError> {
    // Without a trailing `/` or `/.`, which would name what a link leads to.
    let dir: &Path = &dir.components().collect::<PathBuf>();
    let own = std::fs::symlink_metadata(dir).map_err(|e| io("opening", dir, e))?;
    if own.is_symlink() && link_of_another(own.uid(), crate::app::run_provenance::effective_uid()) {
        return Err(JournalError::Io(format!(
            "opening {}: a link that does not belong to root; name the directory it leads to",
            dir.display()
        )));
    }
    let real = dir
        .canonicalize()
        .map_err(|e| io("resolving the path of", dir, e))?;
    let meta = std::fs::symlink_metadata(&real).map_err(|e| io("reading the owner of", dir, e))?;
    if !meta.is_dir() {
        return Err(JournalError::Io(format!(
            "opening {}: not a directory",
            dir.display()
        )));
    }
    Ok((real, (meta.uid(), meta.gid())))
}

/// Whether root (`own_uid` 0) should not follow a link of the user `link_uid`.
fn link_of_another(link_uid: u32, own_uid: u32) -> bool {
    own_uid == 0 && link_uid != 0
}

/// Why a file with these properties is not one of a journal's, or `None`.
fn not_plain(
    is_file: bool,
    names: u64,
    file_uid: u32,
    dir_uid: u32,
    own_uid: u32,
) -> Option<&'static str> {
    if !is_file {
        Some("it is not a regular file; move it away")
    } else if names != 1 {
        Some("the file has more than one name; remove the other hard link")
    } else if file_uid != dir_uid && file_uid != 0 && file_uid != own_uid {
        Some(
            "the file belongs to another user than its directory; give both to the user the service runs as",
        )
    } else {
        None
    }
}

/// Open a file of the journal that is there, through no link, and refuse
/// anything but a regular file with one name and an expected owner.
fn open_plain(path: &Path, access: Access, owner: Owner) -> Result<File, JournalError> {
    let file = no_links::open(path, access).map_err(|e| {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
            JournalError::Io(format!(
                "opening {}: it is a link; a journal file must be a regular file, only the \
                 directory may be reached through a link",
                path.display()
            ))
        } else {
            io("opening", path, e)
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| io("reading the owner of", path, e))?;
    // Reading changes nothing, so any owner will do: root shows a journal
    // that a service writes into a directory of root through its group.
    let dir_uid = if access == Access::Read {
        meta.uid()
    } else {
        owner.0
    };
    match not_plain(
        meta.is_file(),
        meta.nlink(),
        meta.uid(),
        dir_uid,
        crate::app::run_provenance::effective_uid(),
    ) {
        Some(why) => Err(JournalError::Io(format!(
            "opening {}: {why}",
            path.display()
        ))),
        None => Ok(file),
    }
}

/// Create a file of the journal, private to its owner (0600), and give it the
/// directory's owner when [`owner_for_new_file`] says so. Fails when anything
/// is at `path`, so only a file made here ever changes its owner.
fn create_plain(path: &Path, owner: Owner) -> Result<(), JournalError> {
    let file =
        no_links::open(path, Access::CreateNew(0o600)).map_err(|e| io("creating", path, e))?;
    let meta = file
        .metadata()
        .map_err(|e| io("reading the owner of", path, e))?;
    if let Some((uid, gid)) = owner_for_new_file(owner, (meta.uid(), meta.gid()))
        && let Err(e) = std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
    {
        // The service could not open what stays root's.
        let _ = std::fs::remove_file(path);
        return Err(io("giving the directory's owner", path, e));
    }
    Ok(())
}

/// Open the file at `path`, created first when nothing is there.
fn open_or_create(path: &Path, access: Access, owner: Owner) -> Result<File, JournalError> {
    let absent =
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if absent {
        let created = create_plain(path, owner);
        // Another sipnab may have made it meanwhile: then it is there.
        if created.is_err() && std::fs::symlink_metadata(path).is_err() {
            created?;
        }
    }
    open_plain(path, access, owner)
}

/// Create the segment at `path` and open it to append to.
fn create_segment(path: &Path, owner: Owner) -> Result<File, JournalError> {
    create_plain(path, owner)?;
    open_plain(path, Access::Append, owner).inspect_err(|_| {
        // Left there, it would take the number of the next try.
        let _ = std::fs::remove_file(path);
    })
}

/// The owner a file root just created in the journal should be given: the
/// directory's, when root created it in a directory someone else owns.
///
/// The case it exists for: the service runs as `sipnab`, and an operator
/// stops it and runs `sudo sipnab --revert-actions all`, which needs root's
/// privileges for `tfps_ctl`. A segment or lock file that run creates would
/// otherwise stay root's, private (0600), and unreadable by the service when
/// it starts again, which would switch its actions off. Anyone but root can
/// only create files it owns, so nothing else ever needs changing.
fn owner_for_new_file(dir_owner: (u32, u32), file_owner: (u32, u32)) -> Option<(u32, u32)> {
    (file_owner.0 == 0 && file_owner != dir_owner).then_some(dir_owner)
}

/// Make a directory's entries durable.
fn sync_dir(dir: &Path) -> Result<(), JournalError> {
    let open = no_links::open(dir, Access::Read).map_err(|e| io("syncing", dir, e))?;
    if !open.metadata().is_ok_and(|m| m.is_dir()) {
        return Err(JournalError::Io(format!(
            "syncing {}: not a directory",
            dir.display()
        )));
    }
    open.sync_all().map_err(|e| io("syncing", dir, e))
}

#[cfg(test)]
mod append_order_tests {
    //! `append` writes a record, syncs it, and only then returns. A test
    //! cannot see durability on a real file (the page cache answers every read
    //! whether or not the line was synced), so these swap the segment for one
    //! that records the calls it receives.

    use super::{Journal, Segment};
    use std::sync::{Arc, Mutex};

    type TestError = Box<dyn std::error::Error>;

    /// One call a [`Recorder`] received.
    #[derive(Debug, PartialEq)]
    enum Call {
        Write(Vec<u8>),
        Flush,
        Sync,
        Cut(u64),
    }

    /// The calls a [`Recorder`] received, in order, shared with the test.
    type CallLog = Arc<Mutex<Vec<Call>>>;

    /// A segment that logs each call, and fails the write, the sync or the
    /// cut on request.
    #[derive(Debug)]
    struct Recorder {
        log: CallLog,
        fail_write: bool,
        fail_sync: bool,
        fail_cut: bool,
    }

    impl std::io::Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                return Err(std::io::Error::other("write refused"));
            }
            self.log
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?
                .push(Call::Write(buf.to_vec()));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.log
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?
                .push(Call::Flush);
            Ok(())
        }
    }

    impl Segment for Recorder {
        fn sync_data(&mut self) -> std::io::Result<()> {
            if self.fail_sync {
                return Err(std::io::Error::other("sync refused"));
            }
            self.log
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?
                .push(Call::Sync);
            Ok(())
        }
        fn cut(&mut self, len: u64) -> std::io::Result<()> {
            if self.fail_cut {
                return Err(std::io::Error::other("cut refused"));
            }
            self.log
                .lock()
                .map_err(|_| std::io::Error::other("poisoned"))?
                .push(Call::Cut(len));
            Ok(())
        }
    }

    /// A journal in a fresh directory whose segment is a [`Recorder`].
    fn recorded(
        fail_write: bool,
        fail_sync: bool,
    ) -> Result<(tempfile::TempDir, Journal, CallLog), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut journal, _) = Journal::open(dir.path(), "run-seam")?;
        let log = Arc::new(Mutex::new(Vec::new()));
        journal.file = Box::new(Recorder {
            log: Arc::clone(&log),
            fail_write,
            fail_sync,
            fail_cut: false,
        });
        Ok((dir, journal, log))
    }

    fn calls(log: &CallLog) -> Result<Vec<Call>, TestError> {
        Ok(std::mem::take(&mut *log.lock().map_err(|_| "poisoned")?))
    }

    #[test]
    fn append_writes_the_record_then_syncs_it_then_returns() -> Result<(), TestError> {
        let (_d, mut j, log) = recorded(false, false)?;
        let seq = j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        let got = calls(&log)?;
        assert_eq!(got.len(), 2, "one write and one sync: {got:?}");
        assert!(
            matches!(&got[0], Call::Write(b) if b.ends_with(b"\n")),
            "the whole record line is written first: {got:?}"
        );
        assert_eq!(
            got[1],
            Call::Sync,
            "then it is synced, before append returns"
        );
        assert_eq!(seq, 1, "append returns the record's sequence number");
        Ok(())
    }

    #[test]
    fn a_failed_sync_fails_the_append_and_does_not_advance_the_sequence() -> Result<(), TestError> {
        let (_d, mut j, _log) = recorded(false, true)?;
        let err = j
            .append("action_intent", serde_json::json!({"id": "a-1"}))
            .err()
            .ok_or("append succeeded although the sync failed")?;
        assert!(
            err.to_string().contains("syncing"),
            "the error names the sync: {err}"
        );
        assert_eq!(j.seq, 0, "a record whose sync failed is not counted");
        Ok(())
    }

    #[test]
    fn a_failed_write_is_not_synced_and_fails_the_append() -> Result<(), TestError> {
        let (_d, mut j, log) = recorded(true, false)?;
        let err = j
            .append("action_intent", serde_json::json!({"id": "a-1"}))
            .err()
            .ok_or("append succeeded although the write failed")?;
        assert!(
            err.to_string().contains("writing"),
            "the error names the write: {err}"
        );
        assert_eq!(
            calls(&log)?,
            [Call::Cut(0), Call::Sync],
            "what a failed write left is cut off, and the cut is synced"
        );
        assert_eq!(j.seq, 0, "a record that was not written is not counted");
        Ok(())
    }

    #[test]
    fn each_of_several_appends_is_synced_before_the_next_is_written() -> Result<(), TestError> {
        let (_d, mut j, log) = recorded(false, false)?;
        for i in 1..=3_u64 {
            let seq = j.append("action_intent", serde_json::json!({"id": i}))?;
            assert_eq!(seq, i, "sequence numbers count up from 1");
        }
        let got = calls(&log)?;
        let shape: Vec<&str> = got
            .iter()
            .map(|c| match c {
                Call::Write(_) => "write",
                Call::Flush => "flush",
                Call::Sync => "sync",
                Call::Cut(_) => "cut",
            })
            .collect();
        assert_eq!(
            shape,
            ["write", "sync", "write", "sync", "write", "sync"],
            "every record is synced before the next one starts"
        );
        Ok(())
    }

    #[test]
    fn after_a_record_that_could_not_be_cut_off_nothing_more_is_written() -> Result<(), TestError> {
        let (_d, mut j, log) = recorded(false, false)?;
        j.file = Box::new(Recorder {
            log: Arc::clone(&log),
            fail_write: true,
            fail_sync: false,
            fail_cut: true,
        });
        let first = j.append("action_intent", serde_json::json!({"id": "a-1"}));
        assert!(first.is_err(), "the write was refused: {first:?}");
        // The disk works again, but the segment may end in part of a record.
        j.file = Box::new(Recorder {
            log: Arc::clone(&log),
            fail_write: false,
            fail_sync: false,
            fail_cut: false,
        });
        let second = j
            .append("action_intent", serde_json::json!({"id": "a-2"}))
            .err()
            .ok_or("a record was appended after bytes that could not be cut off")?;
        assert!(
            second.to_string().contains("records nothing more"),
            "the error says that this run records no more: {second}"
        );
        assert_eq!(calls(&log)?, Vec::new(), "nothing reached the segment");
        Ok(())
    }

    #[test]
    fn a_record_after_a_failed_one_follows_the_last_that_succeeded() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut j, _) = Journal::open(dir.path(), "run-1")?;
        j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        let segment = j.segment_path().to_path_buf();
        // Part of a record, as a full disk leaves it, then the same failure
        // the append saw: it cuts back to the length of the good records.
        let good = std::fs::read(&segment)?;
        std::fs::write(&segment, [good.as_slice(), b"{\"v\":1,"].concat())?;
        j.file.cut(j.segment_len)?;
        j.append("action_done", serde_json::json!({"id": "a-1"}))?;
        drop(j);
        let read = Journal::read(dir.path())?;
        assert_eq!(read.torn_bytes, 0, "no part of a record is left");
        let kinds: Vec<&str> = read.records.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["action_intent", "action_done"],
            "both records verify"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Journal, JournalError, not_plain, owner_for_new_file};

    type TestError = Box<dyn std::error::Error>;

    /// The error of opening a journal at `dir`, or a failed test.
    fn refused(dir: &std::path::Path) -> Result<String, TestError> {
        match Journal::open(dir, "run-files") {
            Err(e @ JournalError::Io(_)) => Ok(e.to_string()),
            other => Err(format!("expected an I/O refusal, got {other:?}").into()),
        }
    }

    #[test]
    fn a_link_in_place_of_a_journal_file_is_refused_and_not_followed() -> Result<(), TestError> {
        for name in [".lock", "journal-000001.jsonl"] {
            let dir = tempfile::tempdir()?;
            let elsewhere = tempfile::tempdir()?;
            let target = elsewhere.path().join("other");
            std::fs::write(&target, b"kept")?;
            std::os::unix::fs::symlink(&target, dir.path().join(name))?;
            let why = refused(dir.path())?;
            assert!(why.contains(name), "the refusal names the file: {why}");
            assert_eq!(
                std::fs::read(&target)?,
                b"kept",
                "{name}: the target is unchanged"
            );

            let dangling = tempfile::tempdir()?;
            let absent = elsewhere.path().join("absent");
            std::os::unix::fs::symlink(&absent, dangling.path().join(name))?;
            refused(dangling.path())?;
            assert!(
                !absent.exists(),
                "{name}: nothing is created through a link"
            );
        }
        Ok(())
    }

    #[test]
    fn a_file_with_a_second_name_is_refused() -> Result<(), TestError> {
        for name in [".lock", "journal-000001.jsonl"] {
            let dir = tempfile::tempdir()?;
            let other = dir.path().join("other");
            std::fs::write(&other, b"kept")?;
            std::fs::hard_link(&other, dir.path().join(name))?;
            let why = refused(dir.path())?;
            assert!(why.contains("more than one name"), "{name}: {why}");
            assert!(why.contains("hard link"), "{name}: the remedy: {why}");
            assert_eq!(std::fs::read(&other)?, b"kept", "{name}: unchanged");
        }
        Ok(())
    }

    #[test]
    fn a_directory_in_place_of_a_journal_file_is_refused() -> Result<(), TestError> {
        for name in [".lock", "journal-000001.jsonl"] {
            let dir = tempfile::tempdir()?;
            std::fs::create_dir(dir.path().join(name))?;
            refused(dir.path())?;
        }
        Ok(())
    }

    #[test]
    fn only_a_regular_file_with_one_name_and_an_expected_owner_is_used() {
        assert_eq!(not_plain(true, 1, 998, 998, 0), None, "the service's file");
        assert_eq!(not_plain(true, 1, 0, 998, 998), None, "a file of root");
        assert_eq!(not_plain(true, 1, 1000, 998, 1000), None, "our own file");
        assert!(
            not_plain(false, 1, 998, 998, 0).is_some(),
            "no regular file"
        );
        assert!(not_plain(true, 2, 0, 998, 0).is_some(), "a second name");
        assert!(
            not_plain(true, 0, 998, 998, 0).is_some(),
            "no name any more"
        );
        assert!(not_plain(true, 1, 1000, 998, 0).is_some(), "another user's");
    }

    #[test]
    fn root_follows_only_a_link_of_root_to_the_directory() {
        use super::link_of_another;
        assert!(link_of_another(998, 0), "root, a link of the service");
        assert!(!link_of_another(0, 0), "root, a link of root");
        assert!(!link_of_another(998, 998), "the service, its own link");
        assert!(
            !link_of_another(1000, 998),
            "the service cannot give files away"
        );
    }

    #[test]
    fn a_trailing_slash_names_the_same_journal() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut j, _) = Journal::open(&dir.path().join("journal/"), "run-1")?;
        j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        drop(j);
        for spelled in ["journal", "journal/", "journal/."] {
            let read = Journal::read(&dir.path().join(spelled))?;
            assert_eq!(read.records.len(), 1, "{spelled}");
        }
        Ok(())
    }

    #[test]
    fn a_rotation_that_fails_leaves_the_segment_in_use() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut j, _) = Journal::open(dir.path(), "run-1")?;
        j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        let before = j.segment_path().to_path_buf();
        // The next number is taken, so the new segment cannot be made.
        let taken = dir.path().join("journal-000002.jsonl");
        std::fs::create_dir(&taken)?;
        assert!(j.roll_over(serde_json::json!({})).is_err(), "it is taken");
        assert_eq!(j.segment_path(), before, "the old segment stays in use");
        std::fs::remove_dir(&taken)?;
        j.append("action_done", serde_json::json!({"id": "a-1"}))?;
        j.roll_over(serde_json::json!({}))?;
        drop(j);
        let read = Journal::read(dir.path())?;
        assert_eq!(
            read.records.len(),
            3,
            "both records and the checkpoint verify"
        );
        Ok(())
    }

    #[test]
    fn a_segment_without_a_whole_record_after_others_is_made_again() -> Result<(), TestError> {
        for left in [&b""[..], b"{\"v\":1,\"seq\""] {
            segment_made_again(left)?;
        }
        Ok(())
    }

    /// A journal whose second segment holds `left`, opened and rotated.
    fn segment_made_again(left: &[u8]) -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut j, _) = Journal::open(dir.path(), "run-1")?;
        j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        drop(j);
        std::fs::write(dir.path().join("journal-000002.jsonl"), left)?;
        let (mut j, back) = Journal::open(dir.path(), "run-2")?;
        assert_eq!(back.records.len(), 1, "the record before it is read back");
        j.append("action_done", serde_json::json!({"id": "a-1"}))?;
        j.roll_over(serde_json::json!({}))?;
        drop(j);
        assert_eq!(Journal::read(dir.path())?.records.len(), 3, "all verify");
        Ok(())
    }

    #[test]
    fn a_journal_directory_changed_for_a_link_is_not_pruned_or_rotated() -> Result<(), TestError> {
        let above = tempfile::tempdir()?;
        let dir = above.path().join("journal");
        let limits = super::JournalLimits {
            segment_bytes: 1,
            retention: std::time::Duration::ZERO,
        };
        let (mut j, _) = Journal::open_with(&dir, "run-1", limits)?;
        j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        let elsewhere = tempfile::tempdir()?;
        let names = ["journal-000001.jsonl", "journal-000003.jsonl"];
        for n in names {
            std::fs::write(elsewhere.path().join(n), b"kept")?;
        }
        std::fs::rename(&dir, above.path().join("moved"))?;
        std::os::unix::fs::symlink(elsewhere.path(), &dir)?;
        assert!(j.prune_closed().is_err(), "the link is not followed");
        assert!(j.roll_over(serde_json::json!({})).is_err(), "nor to rotate");
        for n in names {
            assert_eq!(std::fs::read(elsewhere.path().join(n))?, b"kept", "{n}");
        }
        assert_eq!(
            std::fs::read_dir(elsewhere.path())?.count(),
            2,
            "nothing new"
        );
        Ok(())
    }

    #[test]
    fn a_journal_in_a_directory_reached_through_a_link_still_opens() -> Result<(), TestError> {
        let real = tempfile::tempdir()?;
        let above = tempfile::tempdir()?;
        let link = above.path().join("state");
        std::os::unix::fs::symlink(real.path(), &link)?;
        let (mut j, _) = Journal::open(&link.join("journal"), "run-1")?;
        j.append("action_intent", serde_json::json!({"id": "a-1"}))?;
        j.roll_over(serde_json::json!({}))?;
        drop(j);
        let (_, back) = Journal::open(&link.join("journal"), "run-2")?;
        assert_eq!(back.records.len(), 2, "both segments are read back");
        Ok(())
    }

    // The chown itself needs root, which no test here runs as; the rule it
    // follows is driven directly.

    #[test]
    fn a_file_root_creates_in_the_services_directory_goes_to_the_service() {
        assert_eq!(
            owner_for_new_file((998, 998), (0, 0)),
            Some((998, 998)),
            "root's revert must leave files the service can open"
        );
    }

    #[test]
    fn a_file_the_owner_creates_is_left_alone() {
        assert_eq!(owner_for_new_file((998, 998), (998, 998)), None);
        assert_eq!(owner_for_new_file((1000, 1000), (1000, 1000)), None);
    }

    #[test]
    fn a_directory_root_owns_keeps_root_files() {
        assert_eq!(owner_for_new_file((0, 0), (0, 0)), None);
    }

    #[test]
    fn nobody_but_root_is_given_someone_elses_ownership() {
        // A non-root creator cannot chown, and must not try.
        assert_eq!(owner_for_new_file((998, 998), (1000, 1000)), None);
    }
}
