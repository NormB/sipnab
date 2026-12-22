// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz the fleet's sealed-file readers: the center's store and intake, the
//! history store's files and a member's spool deliveries all open through
//! [`open_log`], and a spool delivery through [`open_batch`]. Any bytes must
//! open or be refused cleanly, never panic; a key file's text must parse or
//! be refused.
//!
//! Most inputs are built here, so the fuzzer reaches past the cipher: the
//! input chooses the records, the appends and one change to the file (a
//! cut, or a flipped byte). Then the tamper rule is asserted: an unchanged
//! file opens to exactly what was written, and a changed file either is
//! refused or opens to a prefix of what was written that keeps every
//! record of its base. A spool delivery opens whole or not at all.
#![no_main]
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;

use sipnab::app::fleet_calls::{open_batch, seal_batch};
use sipnab::app::fleet_seal::{Draw, Keys, Kind, LogSealer, MasterKey, open_log};
use zeroize::Zeroizing;

/// The kinds a sealed file is.
const KINDS: [Kind; 6] = [
    Kind::Registry,
    Kind::Intake,
    Kind::Spool,
    Kind::Calls,
    Kind::Members,
    Kind::Rollups,
];

/// The most records one input writes.
const MAX_RECORDS: usize = 24;

/// The key of `tests/fixtures/fleet/center-store-format-1.sealed`, so a
/// seed made from that fixture opens.
fn keys() -> Keys {
    Keys::new(MasterKey::from_bytes([1; 32]), Vec::new())
}

/// The random values a sealer draws, fixed so a run repeats.
fn fixed(len: usize) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    Ok(Zeroizing::new(vec![0x5a; len]))
}

/// One change to a file.
enum Change {
    /// None.
    Keep,
    /// The file cut to this many bytes.
    Cut(usize),
    /// The byte at this offset xored with a mask that is not zero.
    Flip(usize, u8),
}

impl Change {
    fn pick(u: &mut Unstructured<'_>, len: usize) -> Result<Self> {
        Ok(match u.int_in_range(0..=2u8)? {
            0 => Self::Keep,
            1 => Self::Cut(u.int_in_range(0..=len.saturating_sub(1))?),
            _ => Self::Flip(
                u.int_in_range(0..=len.saturating_sub(1))?,
                u.int_in_range(1..=255u8)?,
            ),
        })
    }

    fn apply(&self, bytes: &mut Vec<u8>) -> bool {
        match *self {
            Self::Keep => false,
            Self::Cut(at) => {
                bytes.truncate(at);
                true
            }
            Self::Flip(at, mask) => {
                if let Some(b) = bytes.get_mut(at) {
                    *b ^= mask;
                }
                true
            }
        }
    }
}

/// The records an input writes.
fn records(u: &mut Unstructured<'_>) -> Result<Vec<Vec<u8>>> {
    let n = u.int_in_range(0..=MAX_RECORDS)?;
    (0..n).map(|_| u.arbitrary::<Vec<u8>>()).collect()
}

/// A log of `kind`: a base of `base` records and then appends of the rest,
/// as the center writes one, and where each append ends.
fn log(
    kind: Kind,
    all: &[Vec<u8>],
    base: usize,
    cuts: &[usize],
) -> std::result::Result<Vec<u8>, String> {
    let draw: Draw<'_> = &fixed;
    let (mut sealer, header) = LogSealer::new(keys().current(), kind, draw)?;
    let mut file = header.to_vec();
    for record in &all[..base] {
        file.extend(sealer.record(record)?);
    }
    file.extend(sealer.base_end()?);
    let mut from = base;
    for &to in cuts.iter().chain(std::iter::once(&all.len())) {
        let to = to.clamp(from, all.len());
        if to == from {
            continue;
        }
        for record in &all[from..to] {
            file.extend(sealer.record(record)?);
        }
        file.extend(sealer.append_end()?);
        let (at, slot) = sealer.count_slot()?;
        file[at..at + slot.len()].copy_from_slice(&slot);
        from = to;
    }
    Ok(file)
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let kind = KINDS[u.int_in_range(0..=KINDS.len() - 1)?];
    match u.int_in_range(0..=2u8)? {
        0 => {
            let rest = u.take_rest();
            let _ = open_log(rest, &keys(), kind);
            let _ = open_batch(rest, &keys());
            if let Ok(text) = std::str::from_utf8(rest) {
                let _ = MasterKey::parse(text);
            }
        }
        1 => {
            let all = records(&mut u)?;
            let base = u.int_in_range(0..=all.len())?;
            let cuts: Vec<usize> = (0..u.int_in_range(0..=3u8)?)
                .map(|_| u.int_in_range(base..=all.len()))
                .collect::<Result<_>>()?;
            let mut sorted = cuts;
            sorted.sort_unstable();
            let file = log(kind, &all, base, &sorted);
            assert!(file.is_ok(), "a log is sealed: {file:?}");
            let Ok(mut file) = file else {
                return Ok(());
            };
            let changed = Change::pick(&mut u, file.len())?.apply(&mut file);
            match open_log(&file, &keys(), kind) {
                Ok(opened) if !changed => {
                    assert_eq!(
                        opened.records, all,
                        "an unchanged log opens to what was written"
                    );
                    assert!(!opened.torn_tail, "an unchanged log has no torn tail");
                }
                Ok(opened) => {
                    assert!(
                        opened.records.len() >= base && all.starts_with(&opened.records),
                        "a changed log that opens holds its base and a prefix of what was \
                         written: {} of {} records, base {base}",
                        opened.records.len(),
                        all.len()
                    );
                }
                Err(e) => assert!(changed, "an unchanged log opens: {e}"),
            }
        }
        _ => {
            let lines: Vec<String> = records(&mut u)?
                .into_iter()
                .map(|r| String::from_utf8_lossy(&r).into_owned())
                .collect();
            let draw: Draw<'_> = &fixed;
            let file = seal_batch(keys().current(), &lines, draw);
            assert!(file.is_ok(), "a delivery is sealed: {file:?}");
            let Ok(mut file) = file else {
                return Ok(());
            };
            let changed = Change::pick(&mut u, file.len())?.apply(&mut file);
            match open_batch(&file, &keys()) {
                Ok(body) => assert_eq!(
                    body,
                    lines.concat().into_bytes(),
                    "a delivery opens whole or not at all"
                ),
                Err(e) => assert!(changed, "an unchanged delivery opens: {e}"),
            }
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
