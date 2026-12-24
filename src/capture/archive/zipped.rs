// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! ZIP archives, encrypted or not.
//!
//! A ZIP is read through its central directory, which needs a seekable file.
//! An archive named on the command line is opened where it lies. A ZIP found
//! INSIDE another layer, such as a tar or a gzip, is first copied into the
//! walk's private extraction directory, bounded by the inflation ceiling, and
//! read from there. That copy is still encrypted and compressed, and it is
//! deleted as soon as its members are walked.
//!
//! # Encrypted members
//!
//! Each encrypted member is offered to the [`Keyring`](crate::capture::archive::password::Keyring): the password that
//! opened this archive before, then every configured candidate, then the
//! prompt. A wrong password is caught by the format's own check, which is the
//! ZipCrypto check byte or the AES verifier. ZipCrypto's check byte lets one
//! wrong password in 256 through. So a member opened with a password that has
//! not yet proven itself is read in TRIAL: if what comes out is not a capture
//! and its CRC or MAC fails, or the stream breaks, the trial is rolled back and
//! the next candidate is tried. The rollback removes every member, skip and
//! stop the trial recorded.

use std::io::{self, Read};

use super::password::{Container, Trial, Unlock};
use super::{Encryption, Flow, Inflating, Layer, SkipReason, Stop, Walker, member_name};

/// The archive a walk reads: a file it can seek in, and the copy to delete
/// after, when it had to make one.
pub(super) struct Seekable {
    /// The archive's bytes.
    pub(super) file: std::fs::File,
    /// The copy this walk made of a nested archive.
    spill: Option<std::path::PathBuf>,
}

impl Drop for Seekable {
    fn drop(&mut self) {
        if let Some(p) = self.spill.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// What one ZIP entry is, read from the central directory without a password.
struct EntryInfo {
    /// Its name, as a label component.
    name: String,
    /// A directory entry.
    is_dir: bool,
    /// A symbolic link.
    is_symlink: bool,
    /// Its encryption.
    encryption: Encryption,
}

/// One member of a ZIP archive, as the walk found it: where it sits and how
/// it is protected. Read together by both member readers.
#[derive(Clone, Copy)]
struct ZipMember<'a> {
    /// Its index in the archive's central directory.
    index: usize,
    /// The archive's own label, which the member's path starts with.
    archive_label: &'a str,
    /// The member's full label, `<archive>/<path>`.
    child: &'a str,
    /// The containers it sits inside, outermost first, this ZIP included.
    layers: &'a [Layer],
    /// How deeply nested the archive is.
    depth: usize,
    /// How it is encrypted, `Encryption::None` for a plain member.
    encryption: Encryption,
}

impl Walker<'_> {
    /// Open the archive `label` names, from `src`, for reading by seeking.
    ///
    /// The archive the walk started from is reopened as a file. Anything
    /// nested is copied out first, into a file named for its `kind`.
    pub(super) fn seekable_source(
        &mut self,
        src: &mut dyn Read,
        label: &str,
        kind: &str,
    ) -> Result<Seekable, Flow> {
        if let Some(root) = self.root
            && label == self.root_label
        {
            return std::fs::File::open(root)
                .map(|file| Seekable { file, spill: None })
                .map_err(|e| self.broken(label, &e));
        }
        let dir = self.extract_dir().ok_or(Flow::Abort)?;
        self.spills += 1;
        let path = dir.join(format!("z{:05}.{kind}", self.spills));
        let copied = std::fs::OpenOptions::new()
            .write(true)
            .read(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| {
                let limit = self.limits.max_inflated_bytes;
                let n = io::copy(&mut src.take(limit.saturating_add(1)), &mut f)?;
                if n > limit {
                    return Err(io::Error::other(super::CeilingReached));
                }
                Ok(f)
            });
        match copied {
            Ok(file) => Ok(Seekable {
                file,
                spill: Some(path),
            }),
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                Err(self.broken(label, &e))
            }
        }
    }

    /// Walk the members of one ZIP archive.
    pub(super) fn walk_zip(
        &mut self,
        src: &mut dyn Read,
        label: &str,
        layers: &[Layer],
        depth: usize,
    ) -> Flow {
        let source = match self.seekable_source(src, label, "zip") {
            Ok(s) => s,
            Err(flow) => return flow,
        };
        let mut archive = match zip::ZipArchive::new(&source.file) {
            Ok(a) => a,
            Err(e) => {
                self.out.stops.push(Stop::Broken {
                    container: label.to_string(),
                    detail: e.to_string(),
                });
                return Flow::Continue;
            }
        };
        let infos = match entry_infos(&mut archive) {
            Ok(i) => i,
            Err(e) => {
                self.out.stops.push(Stop::Broken {
                    container: label.to_string(),
                    detail: e.to_string(),
                });
                return Flow::Continue;
            }
        };
        if infos.iter().any(|i| i.encryption == Encryption::ZipCrypto) {
            super::password::warn_zipcrypto_once(label);
        }
        for (index, info) in infos.into_iter().enumerate() {
            self.entries += 1;
            if self.entries > self.limits.max_entries {
                self.out.stops.push(Stop::EntryCap {
                    limit: self.limits.max_entries,
                });
                return Flow::Abort;
            }
            let child = format!("{label}/{}", info.name);
            if info.is_dir {
                if self.wanted.is_none() {
                    self.out.directories += 1;
                }
                continue;
            }
            if !self.leads_to_wanted(&child) {
                continue;
            }
            if info.is_symlink {
                self.skip_enc(&child, SkipReason::Link, info.encryption);
                continue;
            }
            if !self.claim(&child) {
                self.skip_enc(&child, SkipReason::DuplicateName, info.encryption);
                continue;
            }
            if let Some(keep) = self.keep {
                let file_name = child.rsplit('/').next().unwrap_or(&child);
                if !keep(file_name) {
                    self.out.filtered += 1;
                    continue;
                }
            }
            let mut next = layers.to_vec();
            next.push(Layer::Zip);
            let member = ZipMember {
                index,
                archive_label: label,
                child: &child,
                layers: &next,
                depth,
                encryption: info.encryption,
            };
            let flow = if info.encryption == Encryption::None {
                self.read_plain(&mut archive, &member)
            } else {
                self.read_encrypted(&mut archive, &member)
            };
            if flow == Flow::Abort {
                return Flow::Abort;
            }
            if self.wanted.is_some() && !self.out.members.is_empty() {
                return Flow::Abort;
            }
        }
        Flow::Continue
    }

    /// Read an unencrypted member.
    fn read_plain(
        &mut self,
        archive: &mut zip::ZipArchive<&std::fs::File>,
        member: &ZipMember<'_>,
    ) -> Flow {
        let ZipMember {
            index,
            child,
            layers,
            depth,
            ..
        } = *member;
        match archive.by_index(index) {
            Ok(file) => {
                let mut inner = Inflating {
                    inner: file,
                    used: std::rc::Rc::clone(&self.used),
                    limit: self.limits.max_inflated_bytes,
                };
                self.walk(&mut inner, child, layers, depth)
            }
            Err(zip::result::ZipError::CompressionMethodNotSupported(m)) => {
                self.skip_enc(child, SkipReason::ZipMethod(m), Encryption::None);
                Flow::Continue
            }
            Err(e) => {
                let e = io::Error::other(e.to_string());
                self.broken(child, &e)
            }
        }
    }

    /// Read an encrypted member, offering it to the keyring.
    fn read_encrypted(
        &mut self,
        archive: &mut zip::ZipArchive<&std::fs::File>,
        member: &ZipMember<'_>,
    ) -> Flow {
        let ZipMember {
            index,
            archive_label,
            child,
            layers,
            depth,
            encryption,
        } = *member;
        let Some(keyring) = self.keyring.take() else {
            self.skip_enc(child, SkipReason::EncryptedNoPassword, encryption);
            return Flow::Continue;
        };
        let member = child
            .strip_prefix(archive_label)
            .map_or(child, |r| r.trim_start_matches('/'));
        let outer_encryption = self.encryption;
        self.encryption = encryption;
        let mut try_one = |password: &[u8]| -> Trial<Flow> {
            match archive.by_index_decrypt(index, password) {
                Err(zip::result::ZipError::InvalidPassword) => Trial::Wrong,
                Err(zip::result::ZipError::CompressionMethodNotSupported(m)) => {
                    Trial::Unsupported(format!("compression method {m}"))
                }
                Err(zip::result::ZipError::UnsupportedArchive(why)) => {
                    Trial::Unsupported(why.to_string())
                }
                Err(e) => Trial::Unsupported(e.to_string()),
                Ok(file) => {
                    let mut inner = Inflating {
                        inner: file,
                        used: std::rc::Rc::clone(&self.used),
                        limit: self.limits.max_inflated_bytes,
                    };
                    let mark = self.checkpoint();
                    let outer_trial = self.trial;
                    self.trial = true;
                    self.rejected = false;
                    let flow = self.walk(&mut inner, child, layers, depth);
                    self.trial = outer_trial;
                    if self.rejected || self.trial_broke(&mark) {
                        self.rejected = false;
                        self.rollback(mark);
                        Trial::Wrong
                    } else {
                        Trial::Opened(flow)
                    }
                }
            }
        };
        let outcome = keyring.unlock(archive_label, member, Container::Zip, &mut try_one);
        self.keyring = Some(keyring);
        self.encryption = outer_encryption;
        match outcome {
            Unlock::Opened(flow) => flow,
            Unlock::NoPassword => {
                self.skip_enc(child, SkipReason::EncryptedNoPassword, encryption);
                Flow::Continue
            }
            Unlock::WrongPassword => {
                self.skip_enc(child, SkipReason::EncryptedWrongPassword, encryption);
                Flow::Continue
            }
            Unlock::Unsupported(why) => {
                self.skip_enc(child, SkipReason::EncryptionUnsupported(why), encryption);
                Flow::Continue
            }
        }
    }
}

/// What every entry of `archive` is, from the central directory alone.
fn entry_infos(
    archive: &mut zip::ZipArchive<&std::fs::File>,
) -> zip::result::ZipResult<Vec<EntryInfo>> {
    let mut out = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let (name, is_dir, is_symlink, encrypted) = {
            let raw = archive.by_index_raw(index)?;
            // zip 9 returns the decoded name (UTF-8, else CP437) as a Result.
            // Only all-ASCII bytes reach its fallible branch, and those are
            // valid UTF-8, so the error does not occur in practice.
            let name = member_name(raw.name()?.as_bytes());
            (name, raw.is_dir(), raw.is_symlink(), raw.encrypted())
        };
        let encryption = if !encrypted {
            Encryption::None
        } else {
            match archive.get_aes_verification_key_and_salt(index)? {
                None => Encryption::ZipCrypto,
                Some(info) => match info.aes_mode {
                    zip::AesMode::Aes128 => Encryption::Aes128,
                    zip::AesMode::Aes192 => Encryption::Aes192,
                    zip::AesMode::Aes256 => Encryption::Aes256,
                },
            }
        };
        out.push(EntryInfo {
            name,
            is_dir,
            is_symlink,
            encryption,
        });
    }
    Ok(out)
}

/// Whether the ZIP in `file` holds an encrypted member, judged from its
/// central directory alone: no password is tried, so a listing that asks this
/// can never become a guessing loop.
///
/// # Errors
///
/// When the file is not a readable ZIP.
pub fn has_encrypted_members(file: &std::fs::File) -> io::Result<bool> {
    let mut archive = zip::ZipArchive::new(file).map_err(|e| io::Error::other(e.to_string()))?;
    for index in 0..archive.len() {
        let raw = archive
            .by_index_raw(index)
            .map_err(|e| io::Error::other(e.to_string()))?;
        if raw.encrypted() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Build ZIP fixtures in a test. The password is always the caller's:
    //! minted at runtime, never written in a source file.

    use std::io::Write;

    /// Any error a fixture builder can fail with; `?` converts into it.
    pub type TestError = Box<dyn std::error::Error>;

    /// How to encrypt a fixture's members.
    #[derive(Clone, Copy)]
    pub enum Lock<'a> {
        /// Not at all.
        None,
        /// With ZipCrypto.
        ZipCrypto(&'a [u8]),
        /// With WinZip AES.
        Aes(zip::AesMode, &'a [u8]),
    }

    /// A ZIP holding `entries`, each encrypted per `lock`, deflated.
    pub fn build(entries: &[(&str, &[u8])], lock: Lock<'_>) -> Result<Vec<u8>, TestError> {
        build_each(
            &entries
                .iter()
                .map(|(n, d)| (*n, *d, lock))
                .collect::<Vec<_>>(),
        )
    }

    /// A ZIP holding `entries`, each with its own lock, deflated.
    pub fn build_each(entries: &[(&str, &[u8], Lock<'_>)]) -> Result<Vec<u8>, TestError> {
        build_with(entries, zip::CompressionMethod::Deflated)
    }

    /// A ZIP holding `entries`, each encrypted per `lock`, stored without
    /// compression.
    pub fn build_stored(entries: &[(&str, &[u8])], lock: Lock<'_>) -> Result<Vec<u8>, TestError> {
        build_with(
            &entries
                .iter()
                .map(|(n, d)| (*n, *d, lock))
                .collect::<Vec<_>>(),
            zip::CompressionMethod::Stored,
        )
    }

    /// A ZIP holding `entries`, each with its own lock, stored without
    /// compression.
    pub fn build_stored_each(entries: &[(&str, &[u8], Lock<'_>)]) -> Result<Vec<u8>, TestError> {
        build_with(entries, zip::CompressionMethod::Stored)
    }

    /// A ZIP holding `entries`, each with its own lock, compressed per
    /// `method`.
    fn build_with(
        entries: &[(&str, &[u8], Lock<'_>)],
        method: zip::CompressionMethod,
    ) -> Result<Vec<u8>, TestError> {
        use zip::unstable::write::FileOptionsExt;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data, lock) in entries {
            let base = zip::write::SimpleFileOptions::default().compression_method(method);
            let opts = match lock {
                Lock::None => base,
                Lock::ZipCrypto(pw) => base
                    .with_deprecated_encryption(pw)
                    .map_err(|e| format!("zipcrypto options for {name}: {e}"))?,
                Lock::Aes(mode, pw) => base.with_aes_encryption_bytes(*mode, pw),
            };
            w.start_file(*name, opts)
                .map_err(|e| format!("start {name}: {e}"))?;
            w.write_all(data)
                .map_err(|e| format!("write {name}: {e}"))?;
        }
        Ok(w.finish()
            .map_err(|e| format!("finish the zip: {e}"))?
            .into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::super::password::{ArchivePassword, Candidate, Keyring, Source};
    use super::super::tar::testutil::{Spec, build as build_tar};
    use super::super::*;
    use super::testutil::{Lock, build, build_each, build_stored, build_stored_each};
    use std::io::Write;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    fn pcap_bytes(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn gzip(data: &[u8]) -> Result<Vec<u8>, TestError> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).map_err(|e| format!("gzip: {e:?}"))?;
        Ok(enc.finish().map_err(|e| format!("gzip: {e:?}"))?)
    }

    fn limits() -> Limits {
        Limits {
            max_inflated_bytes: 64 * 1024 * 1024,
            max_entries: MAX_ENTRIES,
            max_depth: MAX_DEPTH,
        }
    }

    fn secret(label: &str) -> &'static [u8] {
        crate::test_material::key_str(label).as_bytes()
    }

    fn ring(labels: &[&str]) -> Result<Keyring, TestError> {
        Ok(Keyring::new(
            labels
                .iter()
                .map(|l| {
                    ArchivePassword::from_bytes(secret(l))
                        .map(|password| Candidate {
                            password,
                            source: Source::File,
                        })
                        .map_err(|e| format!("valid: {e:?}"))
                })
                .collect::<Result<_, _>>()?,
            None,
        ))
    }

    fn write(
        dir: &std::path::Path,
        name: &str,
        bytes: &[u8],
    ) -> Result<std::path::PathBuf, TestError> {
        let p = dir.join(name);
        std::fs::write(&p, bytes).map_err(|e| format!("write: {e:?}"))?;
        Ok(p)
    }

    fn expand_with(
        path: &std::path::Path,
        keyring: Option<&mut Keyring>,
    ) -> Result<Expansion, TestError> {
        Ok(expand_filtered_with(path, &limits(), None, keyring)
            .map_err(|e| format!("expand: {e:?}"))?)
    }

    fn reasons(exp: &Expansion) -> Vec<(String, SkipReason)> {
        exp.skipped
            .iter()
            .map(|s| {
                (
                    s.label.rsplit('/').next().unwrap_or("").to_string(),
                    s.reason.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn an_unencrypted_zip_reads_like_a_tar() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"alpha");
        let zip = build(&[("set/a.pcap", &a), ("README.txt", b"notes")], Lock::None)?;
        let path = write(tmp.path(), "set.zip", &zip)?;
        let exp = expand_with(&path, None)?;
        assert_eq!(exp.members.len(), 1, "{:?}", exp.skipped);
        assert_eq!(
            exp.members[0].label,
            format!("{}/set/a.pcap", path.display())
        );
        assert_eq!(exp.members[0].layers, vec![Layer::Zip]);
        assert_eq!(exp.members[0].encryption, Encryption::None);
        assert_eq!(
            std::fs::read(&exp.members[0].path).map_err(|e| format!("read: {e:?}"))?,
            a
        );
        assert!(matches!(
            reasons(&exp).as_slice(),
            [(n, SkipReason::NotACapture { .. })] if n == "README.txt"
        ));
        Ok(())
    }

    #[test]
    fn an_aes_zip_opens_with_the_right_password_and_says_why_not_otherwise() -> Result<(), TestError>
    {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"secret call");
        for (mode, want) in [
            (zip::AesMode::Aes128, Encryption::Aes128),
            (zip::AesMode::Aes192, Encryption::Aes192),
            (zip::AesMode::Aes256, Encryption::Aes256),
        ] {
            let zip = build(&[("a.pcap", &a)], Lock::Aes(mode, secret("aes-right")))?;
            let path = write(tmp.path(), "aes.zip", &zip)?;

            let mut right = ring(&["aes-right"])?;
            let exp = expand_with(&path, Some(&mut right))?;
            assert_eq!(exp.members.len(), 1, "{:?}", exp.skipped);
            assert_eq!(exp.members[0].encryption, want);
            assert_eq!(
                std::fs::read(&exp.members[0].path).map_err(|e| format!("read: {e:?}"))?,
                a
            );

            let mut wrong = ring(&["aes-wrong"])?;
            let exp = expand_with(&path, Some(&mut wrong))?;
            assert!(exp.members.is_empty());
            assert_eq!(
                reasons(&exp),
                vec![("a.pcap".to_string(), SkipReason::EncryptedWrongPassword)]
            );
            assert_eq!(exp.skipped[0].encryption, want);

            let exp = expand_with(&path, None)?;
            assert_eq!(
                reasons(&exp),
                vec![("a.pcap".to_string(), SkipReason::EncryptedNoPassword)]
            );
        }
        Ok(())
    }

    #[test]
    fn a_zipcrypto_zip_opens_with_the_second_candidate() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"legacy");
        let zip = build(&[("a.pcap", &a)], Lock::ZipCrypto(secret("zc-right")))?;
        let path = write(tmp.path(), "zc.zip", &zip)?;
        let mut keys = ring(&["zc-wrong", "zc-right"])?;
        let exp = expand_with(&path, Some(&mut keys))?;
        assert_eq!(exp.members.len(), 1, "{:?}", exp.skipped);
        assert_eq!(exp.members[0].encryption, Encryption::ZipCrypto);
        assert_eq!(
            std::fs::read(&exp.members[0].path).map_err(|e| format!("read: {e:?}"))?,
            a
        );
        assert_eq!(keys.attempts(), 2);
        Ok(())
    }

    #[test]
    fn a_password_zip_holding_a_gzipped_capture_opens() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"inside gz");
        let zip = build(
            &[("a.pcap.gz", &gzip(&a)?)],
            Lock::Aes(zip::AesMode::Aes256, secret("gz")),
        )?;
        let path = write(tmp.path(), "gz.zip", &zip)?;
        let exp = expand_with(&path, Some(&mut ring(&["gz"])?))?;
        assert_eq!(exp.members.len(), 1, "{:?}", exp.skipped);
        assert_eq!(exp.members[0].layers, vec![Layer::Zip, Layer::Gzip]);
        assert_eq!(
            std::fs::read(&exp.members[0].path).map_err(|e| format!("read: {e:?}"))?,
            a
        );
        Ok(())
    }

    #[test]
    fn a_password_zip_nested_in_a_tgz_opens_and_its_copy_is_removed() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"deep");
        let zip = build(
            &[("a.pcap", &a)],
            Lock::Aes(zip::AesMode::Aes256, secret("n")),
        )?;
        let tgz = gzip(&build_tar(&[Spec::file("inner.zip", &zip)]))?;
        let path = write(tmp.path(), "outer.tgz", &tgz)?;
        let exp = expand_with(&path, Some(&mut ring(&["n"])?))?;
        assert_eq!(exp.members.len(), 1, "{:?} {:?}", exp.skipped, exp.stops);
        assert_eq!(
            exp.members[0].label,
            format!("{}/inner.zip/a.pcap", path.display())
        );
        assert_eq!(
            exp.members[0].layers,
            vec![Layer::Gzip, Layer::Tar, Layer::Zip]
        );
        let dir = exp.members[0].path.parent().ok_or("dir")?;
        let zips: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("ls: {e:?}"))?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".zip"))
            .collect();
        assert!(zips.is_empty(), "the nested archive's copy is removed");
        Ok(())
    }

    #[test]
    fn a_nested_bomb_inside_a_password_zip_is_refused() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        // A capture header, then four megabytes of zeros: a bomb that reads
        // as a capture all the way to the ceiling.
        let mut payload = pcap_bytes(b"");
        payload.resize(4 * 1024 * 1024, 0);
        let bomb = gzip(&payload)?;
        let zip = build(
            &[("bomb.pcap.gz", &bomb)],
            Lock::Aes(zip::AesMode::Aes256, secret("bomb")),
        )?;
        let path = write(tmp.path(), "bomb.zip", &zip)?;
        let small = Limits {
            max_inflated_bytes: 1024 * 1024,
            ..limits()
        };
        let exp = expand_filtered_with(&path, &small, None, Some(&mut ring(&["bomb"])?))
            .map_err(|e| format!("expand: {e:?}"))?;
        assert!(exp.members.is_empty());
        assert!(
            matches!(exp.stops.as_slice(), [Stop::InflationCap { .. }]),
            "{:?} {:?}",
            exp.stops,
            exp.skipped
        );
        Ok(())
    }

    /// A wrong password that passes ZipCrypto's one-byte check: found by
    /// trying runtime-minted candidates until the check lets one through,
    /// which takes about 256 tries.
    fn false_positive(zip: &[u8]) -> Result<Vec<u8>, TestError> {
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(zip)).map_err(|e| format!("zip: {e:?}"))?;
        for i in 0..100_000u32 {
            let candidate = format!("{}{i}", crate::test_material::key_str("fp-probe"));
            if archive.by_index_decrypt(0, candidate.as_bytes()).is_ok() {
                return Ok(candidate.into_bytes());
            }
        }
        Err("no false positive in 100000 tries: the check byte is not one byte".into())
    }

    #[test]
    fn a_zipcrypto_false_positive_is_caught_and_the_next_candidate_tried() -> Result<(), TestError>
    {
        let a = pcap_bytes(&[7u8; 600]);
        // Deflated, a false positive's garbage breaks the inflater at once.
        false_positive_case(
            &build(&[("a.pcap", &a)], Lock::ZipCrypto(secret("fp-right")))?,
            &a,
        )?;
        // Stored, the garbage reads cleanly and only the CRC at the member's
        // end gives it away.
        false_positive_case(
            &build_stored(&[("a.pcap", &a)], Lock::ZipCrypto(secret("fp-right")))?,
            &a,
        )?;
        Ok(())
    }

    fn false_positive_case(zip: &[u8], a: &[u8]) -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let path = write(tmp.path(), "fp.zip", zip)?;
        let fp = false_positive(zip)?;
        let fp_candidate = || -> Result<Candidate, TestError> {
            Ok(Candidate {
                password: ArchivePassword::from_bytes(&fp).map_err(|e| format!("valid: {e:?}"))?,
                source: Source::File,
            })
        };

        let mut only_fp = Keyring::new(vec![fp_candidate()?], None);
        let exp = expand_with(&path, Some(&mut only_fp))?;
        assert!(exp.members.is_empty(), "a false positive must not be read");
        assert_eq!(
            reasons(&exp),
            vec![("a.pcap".to_string(), SkipReason::EncryptedWrongPassword)]
        );
        assert!(
            exp.stops.is_empty(),
            "the trial left nothing behind: {:?}",
            exp.stops
        );

        let mut both = Keyring::new(
            vec![
                fp_candidate()?,
                Candidate {
                    password: ArchivePassword::from_bytes(secret("fp-right"))
                        .map_err(|e| format!("valid: {e:?}"))?,
                    source: Source::File,
                },
            ],
            None,
        );
        let exp = expand_with(&path, Some(&mut both))?;
        assert_eq!(exp.members.len(), 1, "{:?}", exp.skipped);
        assert_eq!(
            std::fs::read(&exp.members[0].path).map_err(|e| format!("read: {e:?}"))?,
            a
        );
        assert_eq!(both.attempts(), 2);
        Ok(())
    }

    /// `count` different wrong passwords that pass ZipCrypto's one-byte check
    /// on member `index` of `zip`, found the way [`false_positive`] finds
    /// one. Stored, such a member reads to its end as noise of its full size.
    fn false_positives(zip: &[u8], index: usize, count: usize) -> Result<Vec<Vec<u8>>, TestError> {
        let mut archive =
            zip::ZipArchive::new(std::io::Cursor::new(zip)).map_err(|e| format!("zip: {e:?}"))?;
        let mut found = Vec::new();
        for i in 0..100_000u32 {
            if found.len() == count {
                return Ok(found);
            }
            let candidate = format!("{}{i}", crate::test_material::key_str("fp-count-probe"));
            if archive
                .by_index_decrypt(index, candidate.as_bytes())
                .is_ok()
            {
                found.push(candidate.into_bytes());
            }
        }
        Err(format!("fewer than {count} false positives in 100000 tries").into())
    }

    /// A keyring of `passwords`, tried in the order given.
    fn ring_of_bytes(passwords: &[&[u8]]) -> Result<Keyring, TestError> {
        Ok(Keyring::new(
            passwords
                .iter()
                .map(|p| {
                    ArchivePassword::from_bytes(p)
                        .map(|password| Candidate {
                            password,
                            source: Source::File,
                        })
                        .map_err(|e| format!("valid: {e:?}"))
                })
                .collect::<Result<_, _>>()?,
            None,
        ))
    }

    /// The capture every member of the inflation-count ZIPs holds.
    fn counted_capture() -> Vec<u8> {
        pcap_bytes(&[7u8; 4000])
    }

    /// `path` expanded under an inflation ceiling of `limit` bytes.
    fn expand_under(
        path: &std::path::Path,
        limit: u64,
        keyring: Option<&mut Keyring>,
    ) -> Result<Expansion, TestError> {
        let lim = Limits {
            max_inflated_bytes: limit,
            ..limits()
        };
        Ok(
            expand_filtered_with(path, &lim, None, keyring)
                .map_err(|e| format!("expand: {e:?}"))?,
        )
    }

    /// FAILURE (ARCHIVE-TRIAL-INFLATION-COUNT): three wrong passwords each
    /// read the stored member to its end as noise, under the ceiling, and
    /// their sum passes it. Each trial is rolled back and returns its bytes,
    /// so the right password, tried fourth, still has the whole budget.
    #[test]
    fn wrong_zip_passwords_under_the_ceiling_leave_the_budget_to_the_right_one()
    -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = counted_capture();
        let zip = build_stored(&[("a.pcap", &a)], Lock::ZipCrypto(secret("count-right")))?;
        let path = write(tmp.path(), "count.zip", &zip)?;
        let wrong = false_positives(&zip, 0, 3)?;
        let mut keys = ring_of_bytes(&[&wrong[0], &wrong[1], &wrong[2], secret("count-right")])?;
        let exp = expand_under(&path, 2 * a.len() as u64, Some(&mut keys))?;
        assert!(
            exp.stops.is_empty(),
            "three rolled-back trials must not reach the ceiling: {:?}",
            exp.stops
        );
        assert_eq!(
            exp.members.len(),
            1,
            "the fourth password opens the member: {:?}",
            exp.skipped
        );
        assert_eq!(
            std::fs::read(&exp.members[0].path).map_err(|e| format!("read: {e:?}"))?,
            a,
            "the member is the capture that was stored"
        );
        assert_eq!(keys.attempts(), 4, "every password was tried in order");
        Ok(())
    }

    /// EDGE, the boundary: the ceiling is exactly the member's size. A wrong
    /// password's trial ends exactly at the ceiling and is rolled back, and
    /// the right password then reads the member whole.
    #[test]
    fn a_wrong_zip_password_at_exactly_the_ceiling_leaves_room_for_the_right_one()
    -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = counted_capture();
        let zip = build_stored(&[("a.pcap", &a)], Lock::ZipCrypto(secret("exact-right")))?;
        let path = write(tmp.path(), "exact.zip", &zip)?;
        let wrong = false_positives(&zip, 0, 1)?;
        let mut keys = ring_of_bytes(&[&wrong[0], secret("exact-right")])?;
        let exp = expand_under(&path, a.len() as u64, Some(&mut keys))?;
        assert!(
            exp.stops.is_empty(),
            "a member of exactly the ceiling is within it: {:?}",
            exp.stops
        );
        assert_eq!(
            exp.members.len(),
            1,
            "the second password opens the member: {:?}",
            exp.skipped
        );
        assert_eq!(keys.attempts(), 2, "both passwords were tried");
        Ok(())
    }

    /// FAILURE: one password whose trial alone passes the ceiling. The trial
    /// cannot tell a wrong password from a right one on a member this large,
    /// so it is reported as the ceiling, the walk ends, nothing is kept and
    /// no later password is tried.
    #[test]
    fn a_zip_trial_that_alone_passes_the_ceiling_is_a_ceiling_stop() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = counted_capture();
        let zip = build_stored(&[("a.pcap", &a)], Lock::ZipCrypto(secret("over-right")))?;
        let path = write(tmp.path(), "over.zip", &zip)?;
        let wrong = false_positives(&zip, 0, 1)?;
        let limit = a.len() as u64 - 1;
        let mut keys = ring_of_bytes(&[&wrong[0], secret("over-right")])?;
        let exp = expand_under(&path, limit, Some(&mut keys))?;
        assert_eq!(
            exp.stops,
            vec![Stop::InflationCap {
                limit,
                at: format!("{}/a.pcap", path.display()),
            }],
            "the walk reports the ceiling once, at the member"
        );
        assert!(exp.members.is_empty(), "nothing is kept");
        assert!(
            exp.skipped.is_empty(),
            "the member is not reported as locked: {:?}",
            exp.skipped
        );
        assert_eq!(keys.attempts(), 1, "no password is tried after the stop");
        Ok(())
    }

    /// SUCCESS, unchanged: the right password first reads a member of exactly
    /// the ceiling in one attempt, and one byte under the member's size is
    /// refused.
    #[test]
    fn the_right_zip_password_first_reads_up_to_the_ceiling() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = counted_capture();
        let zip = build_stored(&[("a.pcap", &a)], Lock::ZipCrypto(secret("first-right")))?;
        let path = write(tmp.path(), "first.zip", &zip)?;
        let wrong = false_positives(&zip, 0, 1)?;
        let mut keys = ring_of_bytes(&[secret("first-right"), &wrong[0]])?;
        let exp = expand_under(&path, a.len() as u64, Some(&mut keys))?;
        assert_eq!(
            exp.members.len(),
            1,
            "the first password opens the member: {:?} {:?}",
            exp.skipped,
            exp.stops
        );
        assert_eq!(keys.attempts(), 1, "the second password is never tried");

        let mut keys = ring_of_bytes(&[secret("first-right")])?;
        let exp = expand_under(&path, a.len() as u64 - 1, Some(&mut keys))?;
        assert!(
            matches!(exp.stops.as_slice(), [Stop::InflationCap { .. }]),
            "the right password does not lift the ceiling: {:?}",
            exp.stops
        );
        Ok(())
    }

    /// SUCCESS, unchanged: an unencrypted stored member of exactly the
    /// ceiling is read, and one byte under its size is refused.
    #[test]
    fn an_unencrypted_zip_reads_up_to_the_ceiling() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = counted_capture();
        let zip = build_stored(&[("a.pcap", &a)], Lock::None)?;
        let path = write(tmp.path(), "open.zip", &zip)?;
        let exp = expand_under(&path, a.len() as u64, None)?;
        assert_eq!(
            exp.members.len(),
            1,
            "a member of exactly the ceiling is read: {:?}",
            exp.stops
        );
        let exp = expand_under(&path, a.len() as u64 - 1, None)?;
        assert!(exp.members.is_empty(), "nothing is kept past the ceiling");
        assert!(
            matches!(exp.stops.as_slice(), [Stop::InflationCap { .. }]),
            "one byte under the member's size is refused: {:?}",
            exp.stops
        );
        Ok(())
    }

    /// EDGE: a rollback returns the bytes of its own trial and no more. The
    /// two members have different passwords, so a wrong password is tried on
    /// the second member after the first was kept. The first member stays
    /// counted: both are read when they fit under the ceiling exactly, and
    /// the second is refused when the ceiling is one byte lower.
    #[test]
    fn the_bytes_of_a_kept_zip_member_stay_counted_after_a_rollback() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = counted_capture();
        let zip = build_stored_each(&[
            ("a.pcap", &a, Lock::ZipCrypto(secret("kept-first"))),
            ("b.pcap", &a, Lock::ZipCrypto(secret("kept-second"))),
        ])?;
        let path = write(tmp.path(), "kept.zip", &zip)?;
        // The wrong password passes the check of the SECOND member, so its
        // trial reads that member as noise after the first member was kept.
        let wrong = false_positives(&zip, 1, 1)?;
        let both = 2 * a.len() as u64;
        let passwords: [&[u8]; 3] = [secret("kept-first"), &wrong[0], secret("kept-second")];

        let mut keys = ring_of_bytes(&passwords)?;
        let exp = expand_under(&path, both, Some(&mut keys))?;
        assert!(
            exp.stops.is_empty(),
            "the rolled-back trial on the second member must not reach the ceiling: {:?}",
            exp.stops
        );
        assert_eq!(
            exp.members.len(),
            2,
            "both members fit exactly: {:?}",
            exp.skipped
        );

        let mut keys = ring_of_bytes(&passwords)?;
        let exp = expand_under(&path, both - 1, Some(&mut keys))?;
        assert_eq!(exp.members.len(), 1, "the first member is kept");
        assert_eq!(
            exp.stops,
            vec![Stop::InflationCap {
                limit: both - 1,
                at: format!("{}/b.pcap", path.display()),
            }],
            "the second member passes the ceiling, the first one's bytes still counted"
        );
        Ok(())
    }

    #[test]
    fn each_member_is_offered_its_archive_s_remembered_password_first() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"one");
        let b = pcap_bytes(b"two");
        let zip = build(
            &[("a.pcap", &a), ("b.pcap", &b)],
            Lock::Aes(zip::AesMode::Aes256, secret("mem-right")),
        )?;
        let path = write(tmp.path(), "two.zip", &zip)?;
        let mut keys = ring(&["mem-w1", "mem-w2", "mem-right"])?;
        let exp = expand_with(&path, Some(&mut keys))?;
        assert_eq!(exp.members.len(), 2, "{:?}", exp.skipped);
        // Three for the first member, one for the second.
        assert_eq!(keys.attempts(), 4);
        Ok(())
    }

    #[test]
    fn mixed_members_are_each_accounted_for() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"open");
        let b = pcap_bytes(b"locked");
        let zip = build_each(&[
            ("a.pcap", &a, Lock::None),
            (
                "b.pcap",
                &b,
                Lock::Aes(zip::AesMode::Aes256, secret("mixed")),
            ),
        ])?;
        let path = write(tmp.path(), "mixed.zip", &zip)?;
        let exp = expand_with(&path, None)?;
        assert_eq!(exp.members.len(), 1);
        assert_eq!(
            reasons(&exp),
            vec![("b.pcap".to_string(), SkipReason::EncryptedNoPassword)]
        );
        assert_eq!(
            SkipReason::EncryptedNoPassword.code(),
            "encrypted_no_password"
        );
        assert_eq!(
            SkipReason::EncryptedWrongPassword.code(),
            "encrypted_wrong_password"
        );
        Ok(())
    }

    #[test]
    fn extract_member_follows_a_label_into_a_password_zip() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let a = pcap_bytes(b"pointer");
        let zip = build(
            &[("d/a.pcap", &a)],
            Lock::Aes(zip::AesMode::Aes256, secret("ptr")),
        )?;
        let path = write(tmp.path(), "ptr.zip", &zip)?;
        let label = format!("{}/d/a.pcap", path.display());
        let (member, _dir) =
            extract_member_with(&path, &label, &limits(), Some(&mut ring(&["ptr"])?))
                .map_err(|e| format!("walk: {e:?}"))?
                .ok_or("found")?;
        assert_eq!(
            std::fs::read(&member.path).map_err(|e| format!("read: {e:?}"))?,
            a
        );
        Ok(())
    }

    /// A decrypted member lands in a file only its owner can read, whatever
    /// the umask: the directory's 0700 is not the only line.
    #[cfg(unix)]
    #[test]
    fn a_decrypted_member_file_is_owner_only() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let zip = build(
            &[("a.pcap", &pcap_bytes(b"m"))],
            Lock::Aes(zip::AesMode::Aes256, secret("mode")),
        )?;
        let path = write(tmp.path(), "mode.zip", &zip)?;
        let exp = expand_with(&path, Some(&mut ring(&["mode"])?))?;
        let mode = std::fs::metadata(&exp.members[0].path)
            .map_err(|e| format!("stat: {e:?}"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "mode {:o}", mode & 0o777);
        Ok(())
    }

    #[test]
    fn listing_marks_encryption_from_headers_alone() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let locked = write(
            tmp.path(),
            "l.zip",
            &build(
                &[("a.pcap", b"x")],
                Lock::Aes(zip::AesMode::Aes256, secret("l")),
            )?,
        )?;
        let open = write(
            tmp.path(),
            "o.zip",
            &build(&[("a.pcap", b"x")], Lock::None)?,
        )?;
        assert!(
            super::has_encrypted_members(&std::fs::File::open(&locked)?)
                .map_err(|e| format!("read: {e:?}"))?
        );
        assert!(
            !super::has_encrypted_members(&std::fs::File::open(&open)?)
                .map_err(|e| format!("read: {e:?}"))?
        );
        Ok(())
    }
}
