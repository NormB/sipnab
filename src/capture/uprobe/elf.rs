// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Finding the file offset of a function in a shared library.
//!
//! A uprobe is placed at an offset **into the file**, not at a virtual address,
//! and the two are not the same number. A symbol table records `st_value`, a
//! virtual address; the `PT_LOAD` segment containing it maps file offset
//! `p_offset` at virtual address `p_vaddr`, and those differ in real libraries.
//! Measured on this host's `libssl.so.3`: the second `LOAD` maps `p_offset`
//! `0x0a6b68` at `p_vaddr` `0x0b6b68`, a 64 KiB shift. A probe placed at
//! `st_value` for a symbol in that segment lands 64 KiB into the wrong code and
//! reports whatever it finds there as a SIP message.
//!
//! Everything here is a pure function of bytes, so the arithmetic that decides
//! where a probe lands is testable without a kernel, a library, or root.

/// ELF identification bytes and the little-endian 64-bit class this supports.
const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `EI_CLASS` value for 64-bit objects.
const CLASS64: u8 = 2;
/// `EI_DATA` value for little-endian objects.
const LSB: u8 = 1;
/// `sh_type` for a dynamic symbol table.
const SHT_DYNSYM: u32 = 11;
/// `p_type` for a loadable segment.
const PT_LOAD: u32 = 1;
/// Low nibble of `st_info` marking a function.
const STT_FUNC: u8 = 2;
/// Size of one `Elf64_Phdr`, one `Elf64_Shdr` and one `Elf64_Sym`.
///
/// A 64-bit object states each of them, and has no other. The tables are
/// walked in these steps: a smaller one, zero above all, makes the same bytes
/// many entries, and the file then chooses how long the walk takes.
const PHDR_BYTES: usize = 56;
/// See [`PHDR_BYTES`].
const SHDR_BYTES: usize = 64;
/// See [`PHDR_BYTES`].
const SYM_BYTES: usize = 24;

/// Why a symbol could not be turned into a probe offset.
#[derive(Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Not an ELF file at all.
    NotElf,
    /// A 32-bit or big-endian object, which sipnab's probe targets never are.
    Unsupported,
    /// The file is shorter than its own headers claim.
    Truncated,
    /// A table whose entries are not the size every 64-bit object gives them.
    Malformed,
    /// The symbol is absent, or present and not a function.
    NoSuchSymbol(String),
    /// The symbol's address is in no loadable segment, so it has no file offset.
    NotMapped(String),
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotElf => write!(f, "not an ELF object"),
            Self::Unsupported => {
                write!(f, "only little-endian 64-bit ELF objects are supported")
            }
            Self::Truncated => write!(f, "the object is shorter than its headers claim"),
            Self::Malformed => write!(f, "the object's tables have entries of an impossible size"),
            Self::NoSuchSymbol(n) => write!(
                f,
                "'{n}' is not an exported function here. A probe cannot be \
                 placed on a symbol that is absent, and guessing an offset \
                 would read unrelated code"
            ),
            Self::NotMapped(n) => write!(
                f,
                "'{n}' has an address in no PT_LOAD segment, so it has no file \
                 offset to place a probe at"
            ),
        }
    }
}

impl std::error::Error for ElfError {}

/// Read a little-endian `u16` at `at`.
fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let field = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(field.try_into().ok()?))
}

/// Read a little-endian `u32` at `at`.
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let field = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

/// Read a little-endian `u64` at `at`.
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let field = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(field.try_into().ok()?))
}

/// The bytes of entry `i` of a table of `size`-byte entries at `table`.
fn entry(b: &[u8], table: usize, i: usize, size: usize) -> Option<&[u8]> {
    let at = table.checked_add(i.checked_mul(size)?)?;
    b.get(at..at.checked_add(size)?)
}

/// Translate a virtual address to a file offset using the loadable segments.
///
/// This is the step that cannot be skipped: `p_vaddr` and `p_offset` differ in
/// real libraries, so `st_value` is not a file offset even though it often
/// looks like one in the first segment.
fn vaddr_to_file_offset(elf: &[u8], vaddr: u64) -> Option<u64> {
    let e_phoff = u64_at(elf, 0x20)? as usize;
    let e_phentsize = u16_at(elf, 0x36)? as usize;
    let e_phnum = u16_at(elf, 0x38)? as usize;
    if e_phentsize != PHDR_BYTES {
        return None;
    }

    for i in 0..e_phnum {
        let ph = entry(elf, e_phoff, i, PHDR_BYTES)?;
        if u32_at(ph, 0)? != PT_LOAD {
            continue;
        }
        let p_offset = u64_at(ph, 0x08)?;
        let p_vaddr = u64_at(ph, 0x10)?;
        let p_filesz = u64_at(ph, 0x20)?;
        if vaddr >= p_vaddr && vaddr < p_vaddr.checked_add(p_filesz)? {
            return (vaddr - p_vaddr).checked_add(p_offset);
        }
    }
    None
}

/// The file offset of an exported function, for placing a uprobe.
///
/// Version suffixes are stripped, so `SSL_write` matches the
/// `SSL_write@@OPENSSL_3.0.0` that a real `libssl` exports.
///
/// Reads the first dynamic symbol table only. An object has one
/// (System V ABI, "Section Types"), and the header has room for 65,535 that
/// all name the same bytes. So the work is one pass over the file, whatever
/// the file says.
///
/// # Errors
///
/// Every failure is named rather than defaulted. There is no sensible fallback
/// offset: a wrong one silently probes unrelated code.
pub fn function_file_offset(elf: &[u8], want: &str) -> Result<u64, ElfError> {
    if elf.len() < 0x40 || elf.get(..4) != Some(&MAGIC) {
        return Err(ElfError::NotElf);
    }
    if elf.get(4) != Some(&CLASS64) || elf.get(5) != Some(&LSB) {
        return Err(ElfError::Unsupported);
    }

    let e_shoff = u64_at(elf, 0x28).ok_or(ElfError::Truncated)? as usize;
    let e_shentsize = u16_at(elf, 0x3a).ok_or(ElfError::Truncated)? as usize;
    let e_shnum = u16_at(elf, 0x3c).ok_or(ElfError::Truncated)? as usize;
    if e_shnum > 0 && e_shentsize != SHDR_BYTES {
        return Err(ElfError::Malformed);
    }

    let section = |i: usize| entry(elf, e_shoff, i, SHDR_BYTES).ok_or(ElfError::Truncated);
    let field = |sh: &[u8], at: usize| u64_at(sh, at).ok_or(ElfError::Truncated);
    for i in 0..e_shnum {
        let sh = section(i)?;
        if u32_at(sh, 4) != Some(SHT_DYNSYM) {
            continue;
        }
        let sym_off = field(sh, 0x18)? as usize;
        let sym_size = field(sh, 0x20)? as usize;
        if field(sh, 0x38)? as usize != SYM_BYTES {
            return Err(ElfError::Malformed);
        }
        // The string table this symbol table names, rather than any that looks
        // plausible: reading names out of the wrong table yields a symbol that
        // matches by accident.
        let link = u32_at(sh, 0x28).ok_or(ElfError::Truncated)? as usize;
        let str_off = field(section(link)?, 0x18)? as usize;

        for s in 0..(sym_size / SYM_BYTES) {
            let sym = entry(elf, sym_off, s, SYM_BYTES).ok_or(ElfError::Truncated)?;
            let st_name = u32_at(sym, 0).ok_or(ElfError::Truncated)? as usize;
            let st_value = u64_at(sym, 8).ok_or(ElfError::Truncated)?;
            if sym[4] & 0xf != STT_FUNC || st_value == 0 {
                continue;
            }
            let name = str_off
                .checked_add(st_name)
                .and_then(|at| elf.get(at..))
                .ok_or(ElfError::Truncated)?;
            if names(name, want) {
                return vaddr_to_file_offset(elf, st_value)
                    .ok_or_else(|| ElfError::NotMapped(want.to_string()));
            }
        }
        break;
    }
    Err(ElfError::NoSuchSymbol(want.to_string()))
}

/// Whether the string that begins `table` names `want`, with or without a
/// version: `SSL_write@@OPENSSL_3.0.0` is the same function as `SSL_write`.
///
/// Compares no more than `want` is long. Looking for the end of the name
/// first would walk the rest of the file for each symbol of a table whose
/// names have none.
fn names(table: &[u8], want: &str) -> bool {
    table
        .strip_prefix(want.as_bytes())
        .is_some_and(|rest| matches!(rest.first(), Some(0 | b'@')))
}

/// Write-side entry points sipnab knows how to probe, in preference order.
///
/// All three take `(handle, const void *buf, int len)`, so the SAME argument
/// registers and the same banded fetch work for every one of them — only the
/// name differs. That is why supporting wolfSSL costs a list entry rather than
/// a second code path.
///
/// Verified on this host: `libssl.so.3` exports `SSL_write` and **no**
/// `wolfSSL_write`; `libwolfssl.so.42` exports `wolfSSL_write` and **no**
/// `SSL_write` — wolfSSL's OpenSSL compatibility layer does not alias it in the
/// shipped shared object. A hardcoded `SSL_write` therefore attaches to nothing
/// on a wolfSSL build, which is why this list exists rather than a default.
pub const KNOWN_WRITE_SYMBOLS: [&str; 3] = ["SSL_write", "wolfSSL_write", "wolfSSL_send"];

/// Find the first known write entry point this library exports.
///
/// Returns the symbol chosen alongside its file offset, so a caller can NAME
/// which one it probed. An operator debugging "no SIP from my proxy" needs to
/// know sipnab attached to `wolfSSL_write` and not `SSL_write`.
///
/// # Errors
///
/// [`ElfError::NoSuchSymbol`] naming every candidate tried, when the library
/// exports none of them — better than reporting only the last one, which reads
/// as though sipnab looked for one thing.
pub fn resolve_write_symbol(elf: &[u8]) -> Result<(&'static str, u64), ElfError> {
    for sym in KNOWN_WRITE_SYMBOLS {
        if let Ok(off) = function_file_offset(elf, sym) {
            return Ok((sym, off));
        }
    }
    Err(ElfError::NoSuchSymbol(KNOWN_WRITE_SYMBOLS.join(" / ")))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// SECURITY. The headers cannot multiply the work: 65,535 sections that
    /// are the same dynamic symbol table are one table, and entry sizes that
    /// make the same bytes many entries are refused.
    #[test]
    fn repeated_dynsym_sections_are_bounded() {
        const SECTIONS: u16 = u16::MAX;
        const SYMBOLS: usize = 10_000;
        let mut elf = elf_with_symbol("SSL_read", 0x12345);
        // A symbol table of its own, past the rest: functions named SSL_read.
        let symtab = elf.len();
        let mut sym = [0u8; SYM_BYTES];
        sym[..4].copy_from_slice(&1u32.to_le_bytes());
        sym[4] = STT_FUNC;
        sym[8..16].copy_from_slice(&0x12345u64.to_le_bytes());
        elf.extend(std::iter::repeat_n(sym, SYMBOLS).flatten());
        let sections = elf.len();
        let mut dynsym = elf[0x140..0x180].to_vec();
        dynsym[0x18..0x20].copy_from_slice(&(symtab as u64).to_le_bytes());
        let bytes = (SYMBOLS * SYM_BYTES) as u64;
        dynsym[0x20..0x28].copy_from_slice(&bytes.to_le_bytes());
        let strings = elf[0x100..0x140].to_vec();
        elf.extend(strings);
        for _ in 1..SECTIONS {
            elf.extend_from_slice(&dynsym);
        }
        elf[0x28..0x30].copy_from_slice(&(sections as u64).to_le_bytes());
        elf[0x3c..0x3e].copy_from_slice(&SECTIONS.to_le_bytes());

        let begun = std::time::Instant::now();
        assert_eq!(
            function_file_offset(&elf, "SSL_write"),
            Err(ElfError::NoSuchSymbol("SSL_write".into())),
            "the symbol is not there"
        );
        // One table is a millisecond in a debug build; all of them are many
        // seconds.
        assert!(
            begun.elapsed() < std::time::Duration::from_secs(2),
            "took {:?}",
            begun.elapsed()
        );

        for (field, size, why) in [
            (0x3a, 0u16, "a section header of no size"),
            (0x3a, 63, "a section header that is short"),
            (0x178, 0, "a symbol of no size"),
            (0x178, 1, "a symbol of one byte"),
        ] {
            let mut odd = elf_with_symbol("SSL_read", 0x12345);
            odd[field..field + 2].copy_from_slice(&size.to_le_bytes());
            assert_eq!(
                function_file_offset(&odd, "SSL_write"),
                Err(ElfError::Malformed),
                "{why}"
            );
        }
    }

    /// EDGE. Offsets at the end of the address space are a refusal, not an
    /// arithmetic overflow.
    #[test]
    fn offsets_past_the_address_space_are_refused() {
        // e_shoff, the symbol table's sh_offset, the string table's.
        for field in [0x28, 0x158, 0x118] {
            let mut elf = elf_with_symbol("SSL_write", 0x12345);
            elf[field..field + 8].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
            assert_eq!(
                function_file_offset(&elf, "SSL_write"),
                Err(ElfError::Truncated),
                "field at {field:#x}"
            );
        }
        // p_offset of the segment that holds the symbol.
        let mut elf = elf_with_symbol("SSL_write", 0x12345);
        elf[0x80..0x88].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            function_file_offset(&elf, "SSL_write"),
            Err(ElfError::NotMapped("SSL_write".into())),
            "no file offset"
        );
    }

    /// wolfSSL exports `wolfSSL_write` and no `SSL_write`, so a hardcoded
    /// symbol attaches to nothing there. Auto-detection must find it and say
    /// which one it picked.
    #[test]
    fn a_wolfssl_style_library_resolves_to_its_own_write_symbol() {
        let elf = elf_with_symbol("wolfSSL_write", 0x12345);
        assert_eq!(resolve_write_symbol(&elf), Ok(("wolfSSL_write", 0x2345)));
    }

    #[test]
    fn openssl_is_preferred_when_both_are_present() {
        let elf = elf_with_symbol("SSL_write", 0x12010);
        assert_eq!(resolve_write_symbol(&elf), Ok(("SSL_write", 0x2010)));
    }

    /// A library exporting none of them names every candidate, so the operator
    /// sees what was looked for rather than one arbitrary miss.
    #[test]
    fn a_library_with_no_known_entry_point_names_them_all() -> Result<(), TestError> {
        let elf = elf_with_symbol("something_else", 0x12345);
        let err = resolve_write_symbol(&elf)
            .err()
            .ok_or("a library with no known symbol must be refused")?;
        let msg = err.to_string();
        for sym in KNOWN_WRITE_SYMBOLS {
            assert!(msg.contains(sym), "names {sym}: {msg}");
        }
        Ok(())
    }

    /// Build a minimal ELF64 with two `PT_LOAD` segments whose `p_vaddr` and
    /// `p_offset` DIFFER, and one dynamic function symbol in the second.
    ///
    /// The shift is the whole point: it is what makes `st_value` the wrong
    /// answer, and this host's real `libssl` has exactly this shape.
    pub(in crate::capture::uprobe) fn elf_with_symbol(name: &str, st_value: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..4].copy_from_slice(&MAGIC);
        b[4] = CLASS64;
        b[5] = LSB;

        let phoff = 0x40usize;
        let shoff = 0x100usize;
        b[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
        b[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        b[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        b[0x3c..0x3e].copy_from_slice(&2u16.to_le_bytes()); // e_shnum

        // LOAD #0: vaddr == offset == 0, the segment that hides the bug.
        let p0 = phoff;
        b[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[p0 + 0x20..p0 + 0x28].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        // LOAD #1: p_offset 0x2000 maps at p_vaddr 0x12000 — a 0x10000 shift.
        let p1 = phoff + 56;
        b[p1..p1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[p1 + 0x08..p1 + 0x10].copy_from_slice(&0x2000u64.to_le_bytes()); // p_offset
        b[p1 + 0x10..p1 + 0x18].copy_from_slice(&0x12000u64.to_le_bytes()); // p_vaddr
        b[p1 + 0x20..p1 + 0x28].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz

        // Section 0: .dynstr at 0x300. Section 1: .dynsym at 0x200.
        let strtab = 0x300usize;
        let symtab = 0x200usize;
        let s0 = shoff;
        b[s0 + 4..s0 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        b[s0 + 0x18..s0 + 0x20].copy_from_slice(&(strtab as u64).to_le_bytes());
        let s1 = shoff + 64;
        b[s1 + 4..s1 + 8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
        b[s1 + 0x18..s1 + 0x20].copy_from_slice(&(symtab as u64).to_le_bytes());
        b[s1 + 0x20..s1 + 0x28].copy_from_slice(&48u64.to_le_bytes()); // sh_size: 2 syms
        b[s1 + 0x28..s1 + 0x2c].copy_from_slice(&0u32.to_le_bytes()); // sh_link -> section 0
        b[s1 + 0x38..s1 + 0x40].copy_from_slice(&24u64.to_le_bytes()); // sh_entsize

        // Symbol 0 is the null entry; symbol 1 is ours.
        let sym1 = symtab + 24;
        b[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name -> offset 1
        b[sym1 + 4] = STT_FUNC;
        b[sym1 + 8..sym1 + 16].copy_from_slice(&st_value.to_le_bytes());

        b[strtab] = 0;
        b[strtab + 1..strtab + 1 + name.len()].copy_from_slice(name.as_bytes());
        b
    }

    /// The conversion this module exists for. `st_value` 0x12345 sits in a
    /// segment shifted by 0x10000, so the probe belongs at 0x2345.
    #[test]
    fn a_symbol_address_is_converted_to_a_file_offset() {
        let elf = elf_with_symbol("SSL_write", 0x12345);
        assert_eq!(
            function_file_offset(&elf, "SSL_write"),
            Ok(0x2345),
            "st_value must be shifted by (p_vaddr - p_offset), not used raw"
        );
    }

    /// A real `libssl` exports `SSL_write@@OPENSSL_3.0.0`.
    #[test]
    fn a_versioned_symbol_matches_its_bare_name() {
        let elf = elf_with_symbol("SSL_write@@OPENSSL_3.0.0", 0x12010);
        assert_eq!(function_file_offset(&elf, "SSL_write"), Ok(0x2010));
    }

    #[test]
    fn an_absent_symbol_is_named_rather_than_defaulted() {
        let elf = elf_with_symbol("SSL_read", 0x12345);
        assert_eq!(
            function_file_offset(&elf, "SSL_write"),
            Err(ElfError::NoSuchSymbol("SSL_write".into())),
            "there is no sensible fallback offset; a wrong one probes unrelated code"
        );
    }

    /// An address outside every loadable segment has no file offset at all.
    #[test]
    fn an_unmapped_address_is_refused() {
        let elf = elf_with_symbol("SSL_write", 0x9_0000);
        assert_eq!(
            function_file_offset(&elf, "SSL_write"),
            Err(ElfError::NotMapped("SSL_write".into()))
        );
    }

    #[test]
    fn non_elf_and_wrong_class_are_refused_distinctly() {
        assert_eq!(
            function_file_offset(&[0u8; 0x40], "x"),
            Err(ElfError::NotElf)
        );
        let mut e = elf_with_symbol("SSL_write", 0x12345);
        e[4] = 1; // 32-bit
        assert_eq!(
            function_file_offset(&e, "SSL_write"),
            Err(ElfError::Unsupported)
        );
    }

    /// A data symbol is not a probe site.
    #[test]
    fn a_non_function_symbol_is_not_matched() {
        let mut elf = elf_with_symbol("SSL_write", 0x12345);
        let sym1 = 0x200 + 24;
        elf[sym1 + 4] = 1; // STT_OBJECT
        assert_eq!(
            function_file_offset(&elf, "SSL_write"),
            Err(ElfError::NoSuchSymbol("SSL_write".into()))
        );
    }
}
