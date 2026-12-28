// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Finding the TLS libraries a host is **actually using**.
//!
//! A host may carry OpenSSL and wolfSSL at once, and typically does — measured
//! on the development box: 56 processes mapping `libssl.so.3`, 8 mapping
//! `libwolfssl.so.42.2.0`, and two *different* builds of GnuTLS side by side.
//! So "which TLS library is this machine running" has no single answer, and
//! making the operator name one means capturing one and silently missing the
//! rest.
//!
//! The question this module answers is narrower and answerable: **which shared
//! objects are mapped into a running process right now**. That is read from
//! `/proc/<pid>/maps` rather than guessed from the filesystem, because a
//! library present on disk and a library in use are different facts, and only
//! the second one can produce traffic.
//!
//! Identity is the **device and inode**, never the path. One file is reachable
//! through a `libssl.so.3` symlink, a versioned real name, and a different
//! mount path inside a container, and probing each of those separately would
//! install three probe sets on one function. Conversely two builds of one
//! flavor genuinely are two targets: their symbol offsets differ, so a probe
//! computed from one and installed on the other reads the wrong address.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Which TLS implementation a mapped object is.
///
/// Only the ones sipnab can name a write symbol for. GnuTLS is mapped on this
/// very host and is deliberately absent: `gnutls_record_send` has a different
/// signature, and classifying it without a verified symbol would install a
/// probe that reads whatever the second argument register happens to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Flavor {
    /// OpenSSL, and the ABI-compatible forks that keep its symbol names.
    OpenSsl,
    /// wolfSSL, whose native API prefixes the same call.
    WolfSsl,
}

impl Flavor {
    /// Every flavor sipnab probes.
    pub const ALL: [Flavor; 2] = [Flavor::OpenSsl, Flavor::WolfSsl];

    /// The name an operator gives for this flavor (`--uprobe-flavor`, MCP
    /// `flavors`), which [`parse_flavor`] accepts in any case.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::OpenSsl => "openssl",
            Self::WolfSsl => "wolfssl",
        }
    }

    /// The write symbol to probe for this flavor.
    ///
    /// Both take `(ssl, buf, len)`, which is why one banded probe shape serves
    /// both — the flavor changes the **name**, not the argument positions.
    #[must_use]
    pub fn write_symbol(self) -> &'static str {
        match self {
            Self::OpenSsl => "SSL_write",
            Self::WolfSsl => "wolfSSL_write",
        }
    }

    /// How to describe this in operator-facing output.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenSsl => "OpenSSL",
            Self::WolfSsl => "wolfSSL",
        }
    }
}

/// One TLS library in use on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsLibrary {
    /// Path **as the mapping process sees it**, which is not necessarily a
    /// path sipnab can open. See [`TlsLibrary::probe_path`].
    pub path: PathBuf,
    /// The mapped file's inode, which is its identity.
    pub inode: u64,
    /// Which implementation it is, and so which symbol to resolve.
    pub flavor: Flavor,
    /// Processes mapping it, ascending. Evidence for the operator, and the
    /// reason a library with an empty list is never returned.
    pub pids: Vec<u32>,
}

impl TlsLibrary {
    /// A path that names **this** file from sipnab's own mount namespace.
    ///
    /// The path in `/proc/<pid>/maps` is resolved in the *mapping* process's
    /// namespace, and a uprobe is installed with a path resolved in
    /// *sipnab's*. When those namespaces differ the same string names a
    /// different file, and the probe attaches to the wrong one while looking
    /// entirely successful.
    ///
    /// Not hypothetical — measured on the development host, where three
    /// distinct files share the path `/usr/lib/aarch64-linux-gnu/libssl.so.3`:
    /// the host's (inode 21143) and one per container (14166752, 146539451).
    /// Probing the bare path attaches to the host copy and captures nothing
    /// from either container.
    ///
    /// So the inode arbitrates. `/proc/<pid>/root/…` reaches into the mapping
    /// process's filesystem and is checked first; the bare path is accepted
    /// only when it resolves to the same inode. Returns `None` when neither
    /// does, because refusing beats probing a file that merely has the right
    /// name.
    #[must_use]
    pub fn probe_path(&self) -> Option<PathBuf> {
        self.probe_path_under(Path::new("/proc"))
    }

    /// [`Self::probe_path`], with the `/proc` root injectable for tests.
    #[must_use]
    pub fn probe_path_under(&self, proc_root: &Path) -> Option<PathBuf> {
        let relative = self.path.strip_prefix("/").unwrap_or(&self.path);
        for pid in &self.pids {
            let candidate = proc_root.join(pid.to_string()).join("root").join(relative);
            if inode_of(&candidate) == Some(self.inode) {
                return Some(candidate);
            }
        }
        // A process that exited between the walk and now takes its
        // `/proc/<pid>/root` with it, so the direct path is still worth trying.
        (inode_of(&self.path) == Some(self.inode)).then(|| self.path.clone())
    }
}

/// The inode of `path`, or `None` if it cannot be read.
fn inode_of(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.ino())
}

/// Device and inode: the identity of a mapped file, independent of its path.
type FileId = (String, u64);

/// Classify a mapped object by its file name.
///
/// Matches a **basename prefix**, and the prefix is what keeps the two apart:
/// `libwolfssl.so.42` does not *begin* with `libssl`, so it cannot be claimed
/// by the OpenSSL rule. A `contains` match would claim it and then resolve
/// `SSL_write` in a library exporting `wolfSSL_write` — which is why the order
/// of the list below is **not** what protects against that, and mutating the
/// order proves it: the tests stay green. The prefix does the work.
///
/// The prefix must be followed by `.` or `-`, so `libssl.so.3` and
/// `libssl.so.1.1` classify while `libssl-helper.so` is left alone.
#[must_use]
pub fn classify(path: &Path) -> Option<Flavor> {
    let name = path.file_name()?.to_str()?;
    for (prefix, flavor) in [("libwolfssl", Flavor::WolfSsl), ("libssl", Flavor::OpenSsl)] {
        if let Some(rest) = name.strip_prefix(prefix)
            && rest.starts_with(['.', '-'])
        {
            return Some(flavor);
        }
    }
    None
}

/// Pull the file-backed mappings out of one `/proc/<pid>/maps`.
///
/// Yields `(device, inode, path)` for mappings that name a real file. Anonymous
/// mappings carry inode 0 and no path; a mapping whose file has been replaced
/// or removed is marked `(deleted)` by the kernel and is skipped, because the
/// path no longer names the bytes that are executing — a probe installed
/// through it would attach to the *replacement*.
fn file_mappings(maps: &str) -> Vec<(String, u64, PathBuf)> {
    let mut out = Vec::new();
    for line in maps.lines() {
        // address perms offset dev inode [pathname]
        let mut cols = line.split_whitespace();
        let (_addr, _perms, _off) = (cols.next(), cols.next(), cols.next());
        let Some(dev) = cols.next() else { continue };
        let Some(inode) = cols.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        // The path may contain spaces, so take the remainder rather than one
        // column. `(deleted)` is a kernel-appended suffix, not part of it.
        let rest = cols.collect::<Vec<_>>().join(" ");
        if rest.is_empty() || rest.ends_with("(deleted)") || !rest.starts_with('/') {
            continue;
        }
        out.push((dev.to_string(), inode, PathBuf::from(rest)));
    }
    out
}

/// Merge one process's mappings into the accumulating set.
///
/// Separated from the `/proc` walk so the merging rules are testable without a
/// live process table.
fn absorb(found: &mut BTreeMap<FileId, TlsLibrary>, pid: u32, maps: &str) {
    for (dev, inode, path) in file_mappings(maps) {
        let Some(flavor) = classify(&path) else {
            continue;
        };
        let entry = found.entry((dev, inode)).or_insert_with(|| TlsLibrary {
            path,
            inode,
            flavor,
            pids: Vec::new(),
        });
        // Each mapping of one file appears several times per process — the
        // code segment, the read-only data, the relocated GOT. One pid.
        if !entry.pids.contains(&pid) {
            entry.pids.push(pid);
        }
    }
}

/// Every TLS library currently mapped by a process under `proc_root`.
///
/// Ordering is by device and inode, which is stable across runs on one host —
/// so the probe names derived from position do not shuffle between captures.
///
/// Unreadable processes are skipped rather than reported: `/proc` races with
/// process exit constantly, and a pid that vanished mid-walk is normal.
/// Insufficient privilege is *not* silently skipped — the caller checks for an
/// empty result, which is the only outcome that matters and cannot be missed.
#[must_use]
pub fn discover_in(proc_root: &Path) -> Vec<TlsLibrary> {
    let mut found: BTreeMap<FileId, TlsLibrary> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Ok(maps) = std::fs::read_to_string(entry.path().join("maps")) {
            absorb(&mut found, pid, &maps);
        }
    }
    found.into_values().collect()
}

/// Every TLS library currently mapped, on this host.
#[must_use]
pub fn discover() -> Vec<TlsLibrary> {
    discover_in(Path::new("/proc"))
}

/// One library sipnab has decided to probe, and the symbol to probe in it.
///
/// Distinct from [`crate::capture::UprobeTarget`] so this module stays
/// compilable in feature combinations that carry no capture backend at all —
/// the planning rules are ordinary string handling and are worth testing there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedTarget {
    /// Path that names the library from sipnab's own mount namespace.
    pub library: PathBuf,
    /// The write symbol to resolve in it.
    pub symbol: String,
    /// The library's inode when discovery found it, `None` when the operator
    /// named it.
    pub discovered: Option<u64>,
}

/// Most libraries one capture probes of those discovery finds: 64.
///
/// Each takes four probes and four perf rings for every CPU, and any local
/// user can map any number of files with a TLS library's name. A host with
/// one OpenSSL in every container stays below it. Past it, `keep_first`
/// chooses, and a warning counts the rest.
pub const MAX_DISCOVERED_LIBRARIES: usize = 64;

/// Reduce `found` to `most` libraries, and return the ones left out.
///
/// Files that root owns come first, then those that the most processes map. A
/// local user chooses how many processes map a file, and cannot make one of
/// root's.
///
/// # Arguments
///
/// * `owner`: the user that owns a library's file, when that can be read.
fn keep_first(
    found: &mut Vec<TlsLibrary>,
    most: usize,
    owner: impl Fn(&TlsLibrary) -> Option<u32>,
) -> Vec<TlsLibrary> {
    if found.len() <= most {
        return Vec::new();
    }
    // Stable, so libraries alike in both keep their order.
    found.sort_by_cached_key(|lib| (owner(lib) != Some(0), std::cmp::Reverse(lib.pids.len())));
    found.split_off(most)
}

/// The user that owns the file of `lib`, through the path it is probed by. A
/// link put there since does not borrow the owner of what it points to.
fn owner_of(lib: &TlsLibrary) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(lib.probe_path()?)
        .ok()
        .map(|m| m.uid())
}

/// Turn the operator's flags and what was discovered into a probe list.
///
/// Two routes, and the first wins. Explicit `--uprobe-library` paths bypass
/// discovery entirely, which is what reaches a library nothing has mapped yet.
/// Otherwise the discovered set is narrowed by flavor.
///
/// # Errors
///
/// A message for the operator when nothing would be probed, or when a named
/// library cannot be classified and no symbol was given. **Never an empty list
/// returned as success:** a capture attached to nothing produces exactly what a
/// quiet trunk produces, and the difference has to be stated at startup or it
/// will not be noticed at all.
pub fn plan_targets(
    explicit: &[String],
    symbol: Option<&str>,
    flavors: &[Flavor],
    discovered: Vec<TlsLibrary>,
) -> Result<Vec<PlannedTarget>, String> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|path| {
                check_uprobe_path(path).map_err(|e| format!("--uprobe-library: {e}"))?;
                let library = PathBuf::from(path);
                let symbol = match symbol {
                    Some(s) => s.to_string(),
                    None => classify(&library)
                        .ok_or_else(|| {
                            format!(
                                "cannot tell which TLS library --uprobe-library '{path}' is from its name, so \
                                 sipnab does not know which write symbol to probe. Name it \
                                 with --uprobe-symbol (SSL_write for OpenSSL, wolfSSL_write \
                                 for wolfSSL)"
                            )
                        })?
                        .write_symbol()
                        .to_string(),
                };
                Ok(PlannedTarget {
                    library,
                    symbol,
                    discovered: None,
                })
            })
            .collect();
    }

    let mut found = select(discovered, flavors);
    let rest = keep_first(&mut found, MAX_DISCOVERED_LIBRARIES, owner_of);
    if let Some(first) = rest.first() {
        tracing::warn!(
            "uprobe: {} TLS libraries are in use, and sipnab probes at most \
             {MAX_DISCOVERED_LIBRARIES}: root's own first, then the ones the most processes \
             map. {} will NOT be captured, the first of them {}. Name the ones you need with \
             --uprobe-library",
            found.len() + rest.len(),
            rest.len(),
            first.path.display()
        );
    }
    if found.is_empty() {
        return Err(
            "--uprobe-tls: no TLS library is mapped by any process sipnab can see. Either nothing \
             on this host is using OpenSSL or wolfSSL, or sipnab is not privileged \
             enough to read /proc/<pid>/maps — run as root, or name a library with \
             --uprobe-library"
                .to_string(),
        );
    }

    let mut targets = Vec::new();
    let mut unreachable = Vec::new();
    for lib in found {
        match lib.probe_path() {
            Some(library) => targets.push(PlannedTarget {
                library,
                symbol: symbol.map_or_else(
                    || lib.flavor.write_symbol().to_string(),
                    ToString::to_string,
                ),
                discovered: Some(lib.inode),
            }),
            // Named rather than dropped: this is a library that IS carrying
            // traffic and will NOT be captured.
            None => unreachable.push(lib.path.display().to_string()),
        }
    }
    if targets.is_empty() {
        return Err(format!(
            "every TLS library found is unreachable from sipnab's mount namespace \
             ({}). The processes using them are most likely containerized and \
             sipnab cannot read /proc/<pid>/root — run as root",
            unreachable.join(", ")
        ));
    }
    if !unreachable.is_empty() {
        tracing::warn!(
            "uprobe: {} TLS librar{} in use cannot be reached from sipnab's mount \
             namespace and will NOT be captured: {}",
            unreachable.len(),
            if unreachable.len() == 1 { "y" } else { "ies" },
            unreachable.join(", ")
        );
    }
    Ok(targets)
}

/// Whether `path` can be written into a `uprobe_events` line.
///
/// The kernel splits that line on whitespace and ends a command at a newline,
/// and the file is shared by every tracer on the host. A path carrying either
/// writes a command other than the one sipnab built: `\n-:<name>` after a
/// path removes another tracer's probe. So whitespace and control characters
/// are refused, and so is an empty path. This is the one rule; planning and
/// [`super::InstalledProbes::install`] both apply it.
///
/// # Errors
///
/// What is wrong with the path, with the path quoted so an invisible character
/// shows.
pub fn check_uprobe_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err(format!(
            "the library path {path:?} is empty, and a uprobe needs a file to attach to"
        ));
    }
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "the library path {path:?} contains whitespace or a control character, \
             which the kernel's uprobe_events parser would read as the end of the \
             path or of the command"
        ));
    }
    Ok(())
}

/// Turn `start_tls_capture`'s arguments into a probe list.
///
/// An agent may only choose among the libraries discovery found. The
/// command line's `--uprobe-library` reaches any path because the operator
/// typed it; over MCP the names come from a client, and a server running as
/// root would otherwise read and probe whatever file a client pointed it at.
/// A name is accepted when it equals a `path` or `probe_path` that
/// `list_tls_libraries` reports, and the probe goes on the path discovery
/// found, not on the client's string. Matching is on the string alone: the
/// client's path is never opened, so a refusal says nothing about whether it
/// exists. Naming libraries replaces flavor narrowing, as it does on the
/// command line.
///
/// # Errors
///
/// A message for the agent when a name is not one discovery found, or when
/// nothing would be probed.
pub fn plan_mcp_targets(
    named: &[String],
    flavors: &[Flavor],
    discovered: Vec<TlsLibrary>,
) -> Result<Vec<PlannedTarget>, String> {
    if named.is_empty() {
        return plan_targets(&[], None, flavors, discovered);
    }
    let mut chosen: Vec<TlsLibrary> = Vec::new();
    for name in named {
        check_uprobe_path(name)?;
        let found = discovered.iter().find(|lib| {
            lib.path.as_os_str() == name.as_str()
                || lib
                    .probe_path()
                    .is_some_and(|p| p.as_os_str() == name.as_str())
        });
        let Some(lib) = found else {
            return Err(format!(
                "'{name}' is not a TLS library any process on this host has mapped. \
                 Name a path or probe_path that list_tls_libraries reports, or omit \
                 libraries to probe every library found"
            ));
        };
        if !chosen
            .iter()
            .any(|c| c.inode == lib.inode && c.path == lib.path)
        {
            chosen.push(lib.clone());
        }
    }
    plan_targets(&[], None, &[], chosen)
}

/// Parse an operator's `--uprobe-flavor` value.
///
/// # Errors
///
/// The name, when it is not one sipnab probes.
pub fn parse_flavor(name: &str) -> Result<Flavor, String> {
    let lower = name.to_ascii_lowercase();
    Flavor::ALL
        .into_iter()
        .find(|f| f.name() == lower)
        .ok_or_else(|| {
            let names: Vec<&str> = Flavor::ALL.map(Flavor::name).to_vec();
            format!(
                "unknown TLS flavor '{lower}'. sipnab probes {}",
                names.join(" and ")
            )
        })
}

/// Narrow a discovered set to the flavors an operator asked for.
///
/// An empty selection means "whatever is there", which is the default: the
/// point of discovery is that the operator should not have to know.
#[must_use]
pub fn select(libs: Vec<TlsLibrary>, want: &[Flavor]) -> Vec<TlsLibrary> {
    if want.is_empty() {
        return libs;
    }
    libs.into_iter()
        .filter(|l| want.contains(&l.flavor))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// Verbatim shapes from `/proc/<pid>/maps` on the development host.
    const OPENSSL_MAPS: &str = "\
aaaad4c00000-aaaad4c10000 r-xp 00000000 fd:01 21143 /usr/lib/aarch64-linux-gnu/libssl.so.3
aaaad4c10000-aaaad4c20000 r--p 00010000 fd:01 21143 /usr/lib/aarch64-linux-gnu/libssl.so.3
ffff8c000000-ffff8c021000 rw-p 00000000 00:00 0
ffff90000000-ffff90200000 r-xp 00000000 fd:01 9911 /usr/lib/aarch64-linux-gnu/libc.so.6
";

    const WOLFSSL_MAPS: &str = "\
aaaab1200000-aaaab1290000 r-xp 00000000 fd:01 6311876 /usr/lib/aarch64-linux-gnu/libwolfssl.so.42.2.0
";

    /// The requirement, stated as a test: a host running both gets both.
    #[test]
    fn a_host_running_both_flavors_yields_both() -> Result<(), TestError> {
        let mut found = BTreeMap::new();
        absorb(&mut found, 100, OPENSSL_MAPS);
        absorb(&mut found, 101, WOLFSSL_MAPS);

        let libs: Vec<_> = found.into_values().collect();
        let mut flavors: Vec<_> = libs.iter().map(|l| l.flavor).collect();
        flavors.sort_unstable();
        assert_eq!(flavors, vec![Flavor::OpenSsl, Flavor::WolfSsl]);
        assert_eq!(
            libs.iter()
                .map(|l| l.flavor.write_symbol())
                .collect::<Vec<_>>()
                .len(),
            2
        );
        Ok(())
    }

    /// `libwolfssl` contains `libssl`, so a substring match claims it and then
    /// resolves `SSL_write` in a library that exports `wolfSSL_write`.
    #[test]
    fn a_substring_match_would_misclassify_wolfssl_and_a_prefix_does_not() -> Result<(), TestError>
    {
        assert_eq!(
            classify(Path::new("/usr/lib/libwolfssl.so.42.2.0")),
            Some(Flavor::WolfSsl)
        );
        assert_eq!(
            classify(Path::new("/usr/lib/libssl.so.3")),
            Some(Flavor::OpenSsl)
        );
        // Both of these CONTAIN "libssl" and neither begins with it. A
        // `contains` rule would return OpenSsl for both.
        assert_eq!(
            classify(Path::new("/usr/lib/mylibssl.so.3")),
            None,
            "a substring rule would claim this"
        );
        assert_eq!(
            classify(Path::new("/opt/vendor/libwolfssl.so")),
            Some(Flavor::WolfSsl),
            "and would claim this as OpenSSL, probing a symbol it does not export"
        );
        assert_eq!(
            Flavor::WolfSsl.write_symbol(),
            "wolfSSL_write",
            "the flavor decides the symbol, not the argument positions"
        );
        Ok(())
    }

    /// 56 processes map `libssl.so.3` here. That is one probe target.
    #[test]
    fn one_library_mapped_by_many_processes_is_one_target() -> Result<(), TestError> {
        let mut found = BTreeMap::new();
        for pid in 1..=56 {
            absorb(&mut found, pid, OPENSSL_MAPS);
        }
        let libs: Vec<_> = found.into_values().collect();
        assert_eq!(libs.len(), 1, "same device and inode is the same file");
        assert_eq!(libs[0].pids.len(), 56, "but every process is recorded");
        Ok(())
    }

    /// Two builds of one flavor coexist here (GnuTLS 30.37.1 and 30.40.3 were
    /// both mapped). Their symbol offsets differ, so they are two targets.
    #[test]
    fn two_builds_of_one_flavor_are_two_targets() -> Result<(), TestError> {
        let a = "a-b r-xp 0 fd:01 111 /usr/lib/libssl.so.3\n";
        let b = "a-b r-xp 0 fd:01 222 /usr/lib/libssl.so.1.1\n";
        let mut found = BTreeMap::new();
        absorb(&mut found, 1, a);
        absorb(&mut found, 2, b);
        assert_eq!(
            found.len(),
            2,
            "an offset computed from one and installed on the other reads the \
             wrong address"
        );
        Ok(())
    }

    /// The same inode reached by a symlink and by its real name is one file.
    #[test]
    fn one_inode_under_two_names_is_one_target() -> Result<(), TestError> {
        let mut found = BTreeMap::new();
        absorb(&mut found, 1, "a-b r-xp 0 fd:01 777 /usr/lib/libssl.so.3\n");
        absorb(
            &mut found,
            2,
            "a-b r-xp 0 fd:01 777 /usr/lib/libssl.so.3.0.17\n",
        );
        assert_eq!(found.len(), 1, "identity is device and inode, not the path");
        Ok(())
    }

    #[test]
    fn non_tls_and_anonymous_mappings_are_ignored() -> Result<(), TestError> {
        let mut found = BTreeMap::new();
        absorb(&mut found, 1, OPENSSL_MAPS);
        let libs: Vec<_> = found.into_values().collect();
        assert_eq!(libs.len(), 1, "libc and the anonymous mapping are not TLS");
        assert!(classify(Path::new("/usr/lib/libc.so.6")).is_none());
        Ok(())
    }

    /// The kernel marks a replaced file `(deleted)`. The path now names the
    /// replacement, and a probe installed through it attaches to the wrong
    /// bytes — a package upgrade during a capture is exactly this.
    #[test]
    fn a_deleted_mapping_is_not_probed() -> Result<(), TestError> {
        let mut found = BTreeMap::new();
        absorb(
            &mut found,
            1,
            "a-b r-xp 0 fd:01 555 /usr/lib/libssl.so.3 (deleted)\n",
        );
        assert!(found.is_empty());
        Ok(())
    }

    #[test]
    fn selection_narrows_and_an_empty_selection_keeps_everything() -> Result<(), TestError> {
        let mut found = BTreeMap::new();
        absorb(&mut found, 1, OPENSSL_MAPS);
        absorb(&mut found, 2, WOLFSSL_MAPS);
        let all: Vec<_> = found.into_values().collect();

        assert_eq!(select(all.clone(), &[]).len(), 2, "default is everything");
        let only = select(all, &[Flavor::WolfSsl]);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].flavor, Flavor::WolfSsl);
        Ok(())
    }

    /// A `/proc` that yields nothing must yield nothing, not panic — an
    /// unprivileged sipnab reads no `maps` at all.
    #[test]
    fn an_unreadable_proc_yields_nothing_rather_than_failing() -> Result<(), TestError> {
        assert!(discover_in(Path::new("/nonexistent/proc")).is_empty());
        Ok(())
    }

    /// The container case, which is the one that silently captures nothing.
    ///
    /// Two files, one path string. The probe must reach the one the process
    /// actually mapped, and the inode is what decides.
    #[test]
    fn a_containerized_library_is_probed_through_the_process_root() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let root = tmp.path();

        // The "container" copy, reachable only via /proc/4242/root.
        let inside = root.join("4242/root/usr/lib/libssl.so.3");
        std::fs::create_dir_all(inside.parent().ok_or("the path has a parent")?)?;
        std::fs::write(&inside, b"container copy")?;
        let want = inode_of(&inside).ok_or("just written")?;

        let lib = TlsLibrary {
            path: PathBuf::from("/usr/lib/libssl.so.3"),
            inode: want,
            flavor: Flavor::OpenSsl,
            pids: vec![4242],
        };
        assert_eq!(
            lib.probe_path_under(root),
            Some(inside),
            "the bare path names the host's copy, which this process never mapped"
        );
        Ok(())
    }

    /// The same file under a different inode is a different file, and probing
    /// it would report another process's TLS traffic as this one's.
    #[test]
    fn a_path_whose_inode_disagrees_is_refused_rather_than_probed() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let root = tmp.path();
        let inside = root.join("4242/root/usr/lib/libssl.so.3");
        std::fs::create_dir_all(inside.parent().ok_or("the path has a parent")?)?;
        std::fs::write(&inside, b"some other build")?;

        let lib = TlsLibrary {
            path: PathBuf::from("/usr/lib/libssl.so.3"),
            // Deliberately not the inode of anything present.
            inode: u64::MAX,
            flavor: Flavor::OpenSsl,
            pids: vec![4242],
        };
        assert_eq!(
            lib.probe_path_under(root),
            None,
            "refusing beats probing a file that merely has the right name"
        );
        Ok(())
    }

    /// The default is both, because a host running both must capture both.
    #[test]
    fn planning_with_no_flavor_filter_probes_every_library_found() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let libs = vec![
            reachable(&tmp, 11, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?,
            reachable(&tmp, 12, "/usr/lib/libwolfssl.so.42", Flavor::WolfSsl)?,
        ];
        let planned =
            plan_targets(&[], None, &[], libs).map_err(|e| format!("both are reachable: {e:?}"))?;
        assert_eq!(planned.len(), 2);
        let symbols: Vec<&str> = planned.iter().map(|t| t.symbol.as_str()).collect();
        assert!(
            symbols.contains(&"SSL_write") && symbols.contains(&"wolfSSL_write"),
            "each library gets the symbol ITS flavor exports: {symbols:?}"
        );
        Ok(())
    }

    #[test]
    fn planning_narrows_to_the_flavor_asked_for() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let libs = vec![
            reachable(&tmp, 11, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?,
            reachable(&tmp, 12, "/usr/lib/libwolfssl.so.42", Flavor::WolfSsl)?,
        ];
        let planned = plan_targets(&[], None, &[Flavor::WolfSsl], libs)
            .map_err(|e| format!("one matches: {e:?}"))?;
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].symbol, "wolfSSL_write");
        Ok(())
    }

    /// An explicit path bypasses discovery, which is how an operator reaches a
    /// library nothing has mapped yet.
    #[test]
    fn an_explicit_library_bypasses_discovery_and_infers_its_symbol() -> Result<(), TestError> {
        let planned = plan_targets(
            &["/opt/custom/libwolfssl.so.42".to_string()],
            None,
            &[],
            Vec::new(),
        )
        .map_err(|e| format!("explicit paths do not need discovery: {e:?}"))?;
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].symbol, "wolfSSL_write");
        Ok(())
    }

    /// A name sipnab cannot classify is refused with the fix in the message,
    /// rather than probed with a guessed symbol.
    #[test]
    fn an_unclassifiable_library_is_refused_and_says_how_to_proceed() -> Result<(), TestError> {
        let err = plan_targets(
            &["/opt/vendor/libcrypto-x.so".to_string()],
            None,
            &[],
            vec![],
        )
        .err()
        .ok_or("sipnab cannot know the symbol")?;
        assert!(err.contains("--uprobe-symbol"), "must say the fix: {err}");

        // ...and with the symbol supplied it proceeds.
        let ok = plan_targets(
            &["/opt/vendor/libcrypto-x.so".to_string()],
            Some("vendor_send"),
            &[],
            vec![],
        )
        .map_err(|e| format!("an explicit symbol is enough: {e:?}"))?;
        assert_eq!(ok[0].symbol, "vendor_send");
        Ok(())
    }

    /// Finding nothing must be an error at startup. A capture attached to
    /// nothing looks exactly like a quiet trunk.
    #[test]
    fn discovering_nothing_is_an_error_not_an_empty_capture() -> Result<(), TestError> {
        let err = plan_targets(&[], None, &[], Vec::new())
            .err()
            .ok_or("nothing to probe")?;
        assert!(err.contains("--uprobe-library"), "must say the fix: {err}");
        assert!(err.contains("root"), "the usual cause is privilege: {err}");
        Ok(())
    }

    /// A library in use that sipnab cannot reach is named, not skipped — it is
    /// carrying traffic that will be missing from the capture.
    #[test]
    fn an_unreachable_library_is_named_rather_than_silently_dropped() -> Result<(), TestError> {
        let lib = TlsLibrary {
            path: PathBuf::from("/usr/lib/libssl.so.3"),
            inode: u64::MAX,
            flavor: Flavor::OpenSsl,
            pids: vec![999_999],
        };
        let err = plan_targets(&[], None, &[], vec![lib])
            .err()
            .ok_or("unreachable")?;
        assert!(
            err.contains("/usr/lib/libssl.so.3"),
            "the operator must be told WHICH library is missing: {err}"
        );
        Ok(())
    }

    #[test]
    fn a_flavor_name_is_parsed_or_refused() -> Result<(), TestError> {
        assert_eq!(parse_flavor("OpenSSL"), Ok(Flavor::OpenSsl));
        assert_eq!(parse_flavor("wolfssl"), Ok(Flavor::WolfSsl));
        assert!(parse_flavor("gnutls").is_err());
        Ok(())
    }

    /// Build a `TlsLibrary` that really is reachable under a fake `/proc`.
    fn reachable(
        tmp: &tempfile::TempDir,
        pid: u32,
        path: &str,
        flavor: Flavor,
    ) -> Result<TlsLibrary, TestError> {
        let on_disk = tmp
            .path()
            .join(pid.to_string())
            .join("root")
            .join(path.trim_start_matches('/'));
        std::fs::create_dir_all(on_disk.parent().ok_or("the path has a parent")?)?;
        std::fs::write(&on_disk, b"so")?;
        // `probe_path` consults the real /proc, so the test library must be
        // reachable by its own path too.
        Ok(TlsLibrary {
            path: on_disk.clone(),
            inode: inode_of(&on_disk).ok_or("inode_of gives a value")?,
            flavor,
            pids: vec![pid],
        })
    }

    /// The real `/proc` on whatever machine this runs on.
    ///
    /// Asserts only what must hold **everywhere**, because a build container
    /// with no TLS process is a legitimate host and finding nothing there is
    /// the correct answer. What it does prove is that the parser survives a
    /// genuine `maps` file: thousands of lines, spaces in paths, anonymous
    /// mappings, `[stack]` and `[vdso]` pseudo-entries.
    #[test]
    fn the_real_proc_parses_without_inventing_anything() -> Result<(), TestError> {
        for lib in discover() {
            assert!(
                lib.path.is_absolute(),
                "a relative path cannot be probed: {}",
                lib.path.display()
            );
            assert!(
                !lib.pids.is_empty(),
                "a library is only reported because a process maps it"
            );
            assert!(
                classify(&lib.path).is_some(),
                "every reported library classified: {}",
                lib.path.display()
            );
        }
        Ok(())
    }

    // MCP-UPROBE-LIBRARY-INJECTION. The kernel splits a `uprobe_events` line on
    // whitespace and ends a command at a newline, so a library path that
    // carries either writes a command other than the one sipnab built: a
    // newline followed by `-:<name>` removes another tracer's probe.

    #[test]
    fn a_plain_library_path_can_be_written_into_a_probe_line() {
        for ok in [
            "/usr/lib/libssl.so.3",
            "/proc/954/root/usr/lib/libssl.so.3",
            "/opt/a:b/libwolfssl.so.42",
        ] {
            assert_eq!(check_uprobe_path(ok), Ok(()), "{ok:?} is a valid path");
        }
    }

    #[test]
    fn a_path_with_whitespace_or_a_control_character_is_refused() {
        for bad in [
            "",
            "/opt/my lib/libssl.so.3",
            "/lib/libssl.so.3:0x0\n-:sipnab_1_l0_b64",
            "/lib/a\tb.so",
            "/lib/a\rb.so",
            "/lib/a\0b.so",
            "/lib/a\u{7f}b.so",
            "/lib/a\u{85}b.so",
            "/lib/a\u{2028}b.so",
        ] {
            let err = check_uprobe_path(bad).err();
            assert!(
                err.as_deref()
                    .is_some_and(|e| e.contains(&format!("{bad:?}"))),
                "{bad:?} must be refused with the path named: {err:?}"
            );
        }
    }

    /// The CLI route too: an operator's `--uprobe-library` reaches the same
    /// line, and a typo with a space in it should fail at startup, not as a
    /// kernel error after part of the probe set is installed.
    #[test]
    fn an_explicit_library_that_cannot_be_written_is_refused_when_planning() -> Result<(), TestError>
    {
        let err = plan_targets(
            &["/lib/libssl.so.3:0x0\n-:other".to_string()],
            None,
            &[],
            Vec::new(),
        )
        .err()
        .ok_or("a newline in --uprobe-library must be refused")?;
        assert!(err.contains("--uprobe-library"), "names the flag: {err}");
        Ok(())
    }

    /// No names: the discovery route, unchanged.
    #[test]
    fn an_agent_naming_nothing_gets_every_library_found() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let libs = vec![
            reachable(&tmp, 11, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?,
            reachable(&tmp, 12, "/usr/lib/libwolfssl.so.42", Flavor::WolfSsl)?,
        ];
        let planned = plan_mcp_targets(&[], &[], libs).map_err(|e| format!("{e:?}"))?;
        assert_eq!(planned.len(), 2);
        Ok(())
    }

    /// A name `list_tls_libraries` reported selects that library, and the
    /// probe goes on the path discovery found, not on the agent's string.
    #[test]
    fn an_agent_may_name_a_library_discovery_found() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let ssl = reachable(&tmp, 11, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?;
        let wolf = reachable(&tmp, 12, "/usr/lib/libwolfssl.so.42", Flavor::WolfSsl)?;
        let name = wolf.path.display().to_string();
        let planned = plan_mcp_targets(&[name.clone(), name], &[], vec![ssl, wolf.clone()])
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            planned,
            vec![PlannedTarget {
                library: wolf.path.clone(),
                symbol: "wolfSSL_write".to_string(),
                discovered: Some(wolf.inode),
            }],
            "one target, for the library named once or twice"
        );
        Ok(())
    }

    /// SECURITY. A user who maps many files named like a TLS library, each in
    /// many processes, does not take the probes from the host's own library:
    /// the number is limited, and root's files come first.
    #[test]
    fn many_mapped_libraries_do_not_displace_the_host_s_own() -> Result<(), TestError> {
        let tmp = tempfile::tempdir()?;
        let mut libs = (0..MAX_DISCOVERED_LIBRARIES + 5)
            .map(|n| {
                let name = format!("/home/user/{n}/libssl.so.3");
                let mut lib = reachable(&tmp, 100, &name, Flavor::OpenSsl)?;
                lib.pids = (100..200).collect();
                Ok(lib)
            })
            .collect::<Result<Vec<_>, TestError>>()?;
        libs[7].pids.push(200);
        let busiest = libs[7].inode;
        let system = reachable(&tmp, 300, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?;
        libs.push(system.clone());

        let planned = plan_targets(&[], None, &[], libs.clone())?;
        assert_eq!(
            planned.len(),
            MAX_DISCOVERED_LIBRARIES,
            "no more than the limit"
        );

        let owner = |lib: &TlsLibrary| Some(if lib.inode == system.inode { 0 } else { 1000 });
        let rest = keep_first(&mut libs, MAX_DISCOVERED_LIBRARIES, owner);
        assert_eq!(rest.len(), 6, "the others are left out");
        assert_eq!(
            (libs[0].inode, libs[1].inode),
            (system.inode, busiest),
            "root's file, then the one the most processes map"
        );
        Ok(())
    }

    /// Anything else is refused, whether or not the path exists, and the two
    /// refusals read the same: the answer must not tell an agent which paths
    /// exist on the host.
    #[test]
    fn an_agent_may_not_name_a_path_discovery_did_not_find() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let ssl = reachable(&tmp, 11, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?;
        let present = tmp.path().join("not-a-library.so");
        std::fs::write(&present, b"so")?;
        let present = present.display().to_string();
        let absent = tmp.path().join("absent.so").display().to_string();

        let refuse = |name: &str| {
            plan_mcp_targets(&[name.to_string()], &[], vec![ssl.clone()])
                .err()
                .map(|e| e.replace(name, "<NAME>"))
        };
        let on_present = refuse(&present).ok_or("an existing non-library is refused")?;
        let on_absent = refuse(&absent).ok_or("a missing path is refused")?;
        assert!(
            on_present.contains("list_tls_libraries"),
            "says where valid names come from: {on_present}"
        );
        assert_eq!(
            on_present, on_absent,
            "existence must not change the answer"
        );
        Ok(())
    }

    #[test]
    fn an_agent_naming_a_path_with_a_newline_is_refused() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let ssl = reachable(&tmp, 11, "/usr/lib/libssl.so.3", Flavor::OpenSsl)?;
        let injected = format!("{}:0x0\n-:other", ssl.path.display());
        let err = plan_mcp_targets(&[injected], &[], vec![ssl])
            .err()
            .ok_or("refused")?;
        assert!(err.contains("whitespace or a control character"), "{err}");
        Ok(())
    }

    /// Naming libraries replaces flavor narrowing, as `--uprobe-library` does
    /// on the command line: the agent chose the library itself.
    #[test]
    fn named_libraries_are_not_narrowed_by_flavor() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let wolf = reachable(&tmp, 12, "/usr/lib/libwolfssl.so.42", Flavor::WolfSsl)?;
        let planned = plan_mcp_targets(
            &[wolf.path.display().to_string()],
            &[Flavor::OpenSsl],
            vec![wolf],
        )
        .map_err(|e| format!("{e:?}"))?;
        assert_eq!(planned.len(), 1);
        Ok(())
    }
}
