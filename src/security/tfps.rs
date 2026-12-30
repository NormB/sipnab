// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The TFPS peer: finding `tfps_ctl`, asking it, and reading what it answers.
//!
//! # TFPS is optional peer software
//!
//! TFPS is a toll-fraud prevention system an operator may run on the same host
//! as sipnab. It decides which sources to condemn and enforces that decision
//! in the firewall. sipnab reads TFPS's state, and asks it to ban or unban a
//! source only when the operator enables that action (`--allow-action`,
//! `[actions]`; see [`crate::security::actions`]); by default it changes
//! nothing. The two meet through one program, `tfps_ctl`, which sipnab runs as a child
//! process and reads JSON from. There is no `tfps` crate in the manifest and
//! `tfps_label_corpus_test::sipnab_does_not_depend_on_tfps` keeps it that way.
//!
//! A machine with no TFPS runs sipnab unchanged and silent. Nothing here runs
//! at startup: the executable is looked for on `PATH` only when a TFPS tool is
//! invoked, and its absence is an ANSWER -- `installed: false` with the reason
//! -- rather than an error. A non-zero exit or unreadable output IS an error,
//! and it carries `tfps_ctl`'s standard error verbatim, because that text is
//! the only diagnosis anyone will get. One exception, and it is TFPS's own
//! convention: `ban` and `unban` exit 1 when a request was REFUSED, and still
//! print the structured result. A refusal is an answer -- the peer saying no,
//! and why -- so it is reported as one rather than raised.
//!
//! # The contract
//!
//! What `tfps_ctl` prints is pinned by fixtures under `tests/fixtures/` that
//! are byte-identical with the copies in the TFPS tree -- `tfps_contract_test`
//! pins each file's SHA-256 and proves each parses into the type here. Every
//! field is present on every row and `null` when TFPS does not know it, which
//! is why so many are `Option`. The argument shapes sipnab sends follow
//! `tfps_ctl`'s own grammar -- `--db PATH`, `--ttl N`, `--limit N`, each a
//! flag and a value as two `argv` elements -- and are pinned by
//! [`TfpsCommand::argv`]. Nothing a caller typed is ever interpolated into a
//! shell line, and an address reaches the positional slot only after it has
//! parsed as one.
//!
//! # Testable by construction
//!
//! The executable is an INPUT. [`TfpsLocator::with_search_path`] replaces the
//! `PATH` the lookup walks and an explicit path replaces the lookup itself, so
//! a test hands the locator a shell script that echoes a fixture, or exits 3
//! with a message, or a directory holding nothing -- and never needs a real
//! TFPS, and never edits the process environment.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// The executable's name, as looked for on `PATH`.
pub const TFPS_CTL: &str = "tfps_ctl";

/// How long one `tfps_ctl` invocation may run before sipnab stops waiting.
///
/// A peer that hangs must not hang the MCP session or the REST request that
/// asked. Ten seconds is generous for a local SQLite read and far short of
/// any HTTP client's patience.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Most bytes of standard output sipnab reads back from one invocation.
///
/// No list sipnab asks for is anywhere near this: `tfps_labels` and
/// `tfps_dropped` ask for at most a page and one row ([`TfpsPage`]). A peer
/// that streams past it is reported rather than read into memory without
/// bound.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// The answer every TFPS surface gives when the peer is not installed.
///
/// One string, in one place: both doors and the documentation quote it.
pub const NOT_INSTALLED_REASON: &str = "tfps_ctl not found on PATH; pass --tfps-ctl or [tfps] ctl";

/// Where `tfps_ctl` is, or how to look for it.
///
/// Built once from the command line and the config file and carried by both
/// the MCP server and the REST state. Cheap to clone: two optional paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TfpsLocator {
    /// `--tfps-ctl` or `[tfps] ctl`. `None` means look on `PATH` when asked.
    ctl: Option<PathBuf>,
    /// `[tfps] db`, passed through as `--db <path>` on every invocation.
    db: Option<PathBuf>,
    /// The `PATH` to walk instead of the process's own. Tests only; `None`
    /// reads the environment at the moment of the call.
    search_path: Option<OsString>,
}

impl TfpsLocator {
    /// A locator from an explicit executable and an optional database.
    #[must_use]
    pub fn new(ctl: Option<PathBuf>, db: Option<PathBuf>) -> Self {
        Self {
            ctl,
            db,
            search_path: None,
        }
    }

    /// Resolve the flag against the config file: the flag wins.
    ///
    /// # Arguments
    ///
    /// * `cli_ctl` — `--tfps-ctl`, when given.
    /// * `config_ctl` — `[tfps] ctl`, when set.
    /// * `config_db` — `[tfps] db`, when set. There is no flag for it: the
    ///   database is a property of the installation, not of a run.
    #[must_use]
    pub fn resolve(
        cli_ctl: Option<&Path>,
        config_ctl: Option<&Path>,
        config_db: Option<&Path>,
    ) -> Self {
        Self::new(
            cli_ctl.or(config_ctl).map(Path::to_path_buf),
            config_db.map(Path::to_path_buf),
        )
    }

    /// Walk this `PATH` instead of the process's own.
    ///
    /// The executable is an input to every test, and the process environment
    /// is shared by every test in the binary; this is how a test says "no
    /// TFPS here" without unsetting `PATH` for its neighbors.
    #[must_use]
    pub fn with_search_path(mut self, path: impl Into<OsString>) -> Self {
        self.search_path = Some(path.into());
        self
    }

    /// The explicit executable, when one was configured.
    #[must_use]
    pub fn ctl(&self) -> Option<&Path> {
        self.ctl.as_deref()
    }

    /// The database passed through as `--db`, when one was configured.
    #[must_use]
    pub fn db(&self) -> Option<&Path> {
        self.db.as_deref()
    }

    /// Where `tfps_ctl` is, or `None` when it is nowhere sipnab may look.
    ///
    /// An explicit path is returned as given, whether or not it exists: the
    /// operator named it, and a name that does not run is reported by the
    /// spawn as an error naming the path, not folded into "not installed".
    /// With no explicit path, every directory of `path_var` is searched for a
    /// regular file named [`TFPS_CTL`].
    ///
    /// # Arguments
    ///
    /// * `path_var` — the `PATH` value to walk; `None` is an empty path.
    #[must_use]
    pub fn locate_in(&self, path_var: Option<&OsStr>) -> Option<PathBuf> {
        if let Some(ctl) = &self.ctl {
            return Some(ctl.clone());
        }
        let path_var = path_var?;
        std::env::split_paths(path_var)
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(TFPS_CTL))
            .find(|candidate| candidate.is_file())
    }

    /// [`Self::locate_in`] over the search path this locator carries, or the
    /// process's `PATH` when it carries none.
    #[must_use]
    pub fn locate(&self) -> Option<PathBuf> {
        match &self.search_path {
            Some(p) => self.locate_in(Some(p.as_os_str())),
            None => self.locate_in(std::env::var_os("PATH").as_deref()),
        }
    }

    /// Run one command against the peer and hand back what it wrote.
    ///
    /// # Errors
    ///
    /// [`TfpsError`] for a peer that could not be started, overran
    /// [`DEFAULT_TIMEOUT`], or wrote more than [`MAX_OUTPUT_BYTES`]. A
    /// non-zero exit is NOT an error here -- the typed readers decide what it
    /// means, because for `ban` and `unban` it means "refused" and the
    /// result is still on standard output. A peer that is not installed is
    /// not an error either: see [`Invocation::NotInstalled`].
    pub fn invoke(&self, cmd: &TfpsCommand) -> Result<Invocation, TfpsError> {
        self.invoke_with(cmd, DEFAULT_TIMEOUT)
    }

    /// [`Self::invoke`] with the wait bounded by `timeout`.
    ///
    /// # Errors
    ///
    /// As [`Self::invoke`].
    pub fn invoke_with(
        &self,
        cmd: &TfpsCommand,
        timeout: Duration,
    ) -> Result<Invocation, TfpsError> {
        let Some(ctl) = self.locate() else {
            return Ok(Invocation::NotInstalled {
                reason: NOT_INSTALLED_REASON.to_string(),
            });
        };
        let ran = run_bounded(&ctl, &cmd.argv(self.db()), timeout)?;
        Ok(Invocation::Answered {
            ctl,
            status: ran.status,
            stdout: ran.stdout,
            stderr: ran.stderr,
        })
    }

    /// `tfps_ctl status --json`.
    ///
    /// # Errors
    ///
    /// As [`Self::invoke`], plus [`TfpsError::Failed`] on a non-zero exit and
    /// [`TfpsError::Unparseable`] when the output is not one status object.
    pub fn status(&self) -> Result<Reply<TfpsStatus>, TfpsError> {
        self.ask(&TfpsCommand::Status, parse_object)
    }

    /// `tfps_ctl banned --json`: every source currently condemned.
    ///
    /// # Errors
    ///
    /// As [`Self::status`].
    pub fn banned(&self) -> Result<Reply<Vec<TfpsBanned>>, TfpsError> {
        self.ask(&TfpsCommand::Banned, parse_lines)
    }

    /// `tfps_ctl dropped --json --limit N`: what the enforcement has dropped,
    /// per source, the most dropped first. At most `page` rows.
    ///
    /// # Errors
    ///
    /// As [`Self::status`].
    pub fn dropped(&self, page: usize) -> Result<Reply<TfpsPage<TfpsDropped>>, TfpsError> {
        self.ask_page(|limit| TfpsCommand::Dropped { limit }, page)
    }

    /// `tfps_ctl log --json --limit N`: the audit log the label harness
    /// scores against, newest first. At most `page` rows, which the surfaces
    /// choose with [`page_rows`].
    ///
    /// # Errors
    ///
    /// As [`Self::status`].
    pub fn labels(&self, page: usize) -> Result<Reply<TfpsPage<TfpsLabel>>, TfpsError> {
        self.ask_page(|limit| TfpsCommand::Labels { limit }, page)
    }

    /// Ask a list command that TFPS limits for `page` rows and one more, and
    /// keep `page` of them. The extra row is the only way to know that TFPS
    /// holds more: its answer does not say so.
    fn ask_page<T: for<'de> Deserialize<'de>>(
        &self,
        command: fn(u64) -> TfpsCommand,
        page: usize,
    ) -> Result<Reply<TfpsPage<T>>, TfpsError> {
        let limit = u64::try_from(page).unwrap_or(u64::MAX).saturating_add(1);
        Ok(match self.ask(&command(limit), parse_lines)? {
            Reply::NotInstalled { reason } => Reply::NotInstalled { reason },
            Reply::Answered {
                ctl,
                value: mut rows,
            } => {
                let more = rows.len() > page;
                rows.truncate(page);
                Reply::Answered {
                    ctl,
                    value: TfpsPage { rows, more },
                }
            }
        })
    }

    /// `tfps_ctl ban <ip> --json [--ttl N]`.
    ///
    /// An operator action. sipnab relays it and reports what TFPS decided,
    /// including a refusal -- which TFPS signals with exit 1 and the same
    /// structured line; it does not decide anything itself.
    ///
    /// # Errors
    ///
    /// As [`Self::status`], except that exit 1 beside a readable result is a
    /// refusal, not an error.
    ///
    /// Takes an [`ActionPermit`](crate::security::actions::ActionPermit):
    /// banning changes another system, which sipnab does only when the
    /// operator enabled it for the surface asking.
    pub fn ban(
        &self,
        _permit: &crate::security::actions::ActionPermit,
        ip: IpAddr,
        ttl_secs: Option<u64>,
    ) -> Result<Reply<TfpsAction>, TfpsError> {
        self.ask(&TfpsCommand::Ban { ip, ttl_secs }, parse_action)
    }

    /// `tfps_ctl unban <ip> --json`.
    ///
    /// # Errors
    ///
    /// As [`Self::ban`].
    ///
    /// Takes an [`ActionPermit`](crate::security::actions::ActionPermit), as
    /// [`Self::ban`] does.
    pub fn unban(
        &self,
        _permit: &crate::security::actions::ActionPermit,
        ip: IpAddr,
    ) -> Result<Reply<TfpsAction>, TfpsError> {
        self.ask(&TfpsCommand::Unban { ip }, parse_action)
    }

    /// Invoke `cmd` and read its output with `parse`.
    ///
    /// A zero exit is parsed. A non-zero exit is parsed only when the
    /// command is one whose refusal comes with a result (`ban`, `unban`) --
    /// and if that parse fails, the exit is reported as the failure it was,
    /// stderr and all.
    fn ask<T>(
        &self,
        cmd: &TfpsCommand,
        parse: fn(&str) -> Result<T, String>,
    ) -> Result<Reply<T>, TfpsError> {
        match self.invoke(cmd)? {
            Invocation::NotInstalled { reason } => Ok(Reply::NotInstalled { reason }),
            Invocation::Answered {
                ctl,
                status,
                stdout,
                stderr,
            } => {
                let succeeded = status == Some(0);
                if !succeeded && !cmd.refusal_carries_a_result() {
                    return Err(TfpsError::Failed {
                        ctl,
                        subcommand: cmd.subcommand().to_string(),
                        status,
                        stderr,
                    });
                }
                match parse(&stdout) {
                    Ok(value) => Ok(Reply::Answered { ctl, value }),
                    Err(what) if succeeded => Err(TfpsError::Unparseable {
                        ctl,
                        subcommand: cmd.subcommand().to_string(),
                        what,
                    }),
                    Err(_) => Err(TfpsError::Failed {
                        ctl,
                        subcommand: cmd.subcommand().to_string(),
                        status,
                        stderr,
                    }),
                }
            }
        }
    }
}

/// One thing sipnab asks `tfps_ctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TfpsCommand {
    /// `status --json`.
    Status,
    /// `banned --json`.
    Banned,
    /// `dropped --json --limit N`. Always a limit: see [`TfpsPage`].
    Dropped {
        /// Rows TFPS may return, the most dropped first.
        limit: u64,
    },
    /// `log --json --limit N`. Always a limit: see [`TfpsPage`].
    Labels {
        /// Rows TFPS may return, newest first.
        limit: u64,
    },
    /// `ban <ip> --json [--ttl N]`. sipnab sends no `--reason`, so TFPS
    /// lists the ban with the reason `manual`.
    Ban {
        /// The source to condemn.
        ip: IpAddr,
        /// How long the ban lasts, seconds; `0` is forever; TFPS's default
        /// (3600) when absent.
        ttl_secs: Option<u64>,
    },
    /// `unban <ip> --json`.
    Unban {
        /// The source to release.
        ip: IpAddr,
    },
}

impl TfpsCommand {
    /// The subcommand word, for messages.
    #[must_use]
    pub fn subcommand(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Banned => "banned",
            Self::Dropped { .. } => "dropped",
            Self::Labels { .. } => "log",
            Self::Ban { .. } => "ban",
            Self::Unban { .. } => "unban",
        }
    }

    /// Whether a non-zero exit from this command still comes with the
    /// structured result on standard output.
    ///
    /// `ban` and `unban` exit 1 when the request was refused -- the host's
    /// own address, an `ignoreip` entry, an address that was not blocked --
    /// and print the same line they print for success, with `refused` filled
    /// in. That is TFPS answering, not TFPS failing.
    #[must_use]
    pub fn refusal_carries_a_result(&self) -> bool {
        matches!(self, Self::Ban { .. } | Self::Unban { .. })
    }

    /// The arguments handed to `tfps_ctl`, in its own grammar.
    ///
    /// Every option is a flag and a value as two elements (`--ttl`, `3600`),
    /// which is the only spelling `tfps_ctl` parses. The address is a parsed
    /// [`IpAddr`] rendered back, so nothing but an address can reach the
    /// positional slot, and nothing here ever goes through a shell.
    #[must_use]
    pub fn argv(&self, db: Option<&Path>) -> Vec<OsString> {
        let mut out: Vec<OsString> = vec![self.subcommand().into(), "--json".into()];
        match self {
            Self::Status | Self::Banned => {}
            Self::Dropped { limit } | Self::Labels { limit } => {
                out.push("--limit".into());
                out.push(limit.to_string().into());
            }
            Self::Ban { ip, ttl_secs } => {
                out.push(ip.to_string().into());
                if let Some(ttl) = ttl_secs {
                    out.push("--ttl".into());
                    out.push(ttl.to_string().into());
                }
            }
            Self::Unban { ip } => out.push(ip.to_string().into()),
        }
        if let Some(db) = db {
            out.push("--db".into());
            out.push(db.as_os_str().to_os_string());
        }
        out
    }
}

/// What came back from running `tfps_ctl`, before it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// No executable to run. A result, not an error: the ordinary case on a
    /// machine without TFPS.
    NotInstalled {
        /// [`NOT_INSTALLED_REASON`], so every surface says the same thing.
        reason: String,
    },
    /// The peer ran to completion.
    Answered {
        /// The executable that answered, for the record.
        ctl: PathBuf,
        /// Its exit status; `None` when a signal ended it.
        status: Option<i32>,
        /// Its standard output.
        stdout: String,
        /// Its standard error.
        stderr: String,
    },
}

/// A typed answer from the peer, or the fact that there is no peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply<T> {
    /// No executable to run; see [`Invocation::NotInstalled`].
    NotInstalled {
        /// [`NOT_INSTALLED_REASON`].
        reason: String,
    },
    /// The peer answered and its output parsed.
    Answered {
        /// The executable that answered.
        ctl: PathBuf,
        /// What it said.
        value: T,
    },
}

/// Why an invocation did not produce a usable answer.
///
/// Every variant that reached the peer carries its standard error verbatim.
/// That text is the peer's own diagnosis and the only one a caller will get;
/// paraphrasing it would lose the part that matters.
#[derive(Debug)]
pub enum TfpsError {
    /// The executable could not be started.
    Spawn {
        /// What sipnab tried to run.
        ctl: PathBuf,
        /// The operating system's reason.
        error: std::io::Error,
    },
    /// The peer exited non-zero without a result.
    Failed {
        /// What ran.
        ctl: PathBuf,
        /// Which subcommand.
        subcommand: String,
        /// The exit status, or `None` when a signal ended it.
        status: Option<i32>,
        /// Its standard error, verbatim.
        stderr: String,
    },
    /// The peer exited zero and wrote something this reader cannot use.
    Unparseable {
        /// What ran.
        ctl: PathBuf,
        /// Which subcommand.
        subcommand: String,
        /// What was wrong with the output.
        what: String,
    },
    /// The peer did not finish inside the wait.
    TimedOut {
        /// What ran.
        ctl: PathBuf,
        /// How long sipnab waited.
        after: Duration,
        /// Whatever it had written to standard error by then.
        stderr: String,
    },
    /// The peer wrote more standard output than sipnab reads.
    OutputTooLarge {
        /// What ran.
        ctl: PathBuf,
        /// The cap it passed.
        cap: usize,
    },
}

/// Parse the address a ban or unban names, refusing what TFPS cannot hold.
///
/// TFPS keys its block map by IPv4 address. `tfps_ctl ban 2001:db8::1` does
/// not refuse the address, it fails: `error: 2001:db8::1: invalid IPv4
/// address syntax`, exit 1 and no JSON (sippulse/tfps `master` at `984577dc`,
/// run 2026-09-18). Refusing here makes it the caller's mistake, answered as
/// one with the reason, instead of a peer failure. The REST routes and the MCP
/// tools both parse through this, so the two surfaces cannot disagree.
///
/// # Errors
/// A message naming what was wrong: not an address at all, or an IPv6 one.
pub fn tfps_address(s: &str) -> Result<IpAddr, String> {
    match s.trim().parse::<IpAddr>() {
        Ok(ip @ IpAddr::V4(_)) => Ok(ip),
        Ok(IpAddr::V6(_)) => Err(format!(
            "ip must be an IPv4 address: TFPS blocks IPv4 only, got {s:?}"
        )),
        Err(_) => Err(format!("ip must be an IPv4 address, got {s:?}")),
    }
}

/// The rows a caller's `limit` gets, at most `cap` (`--api-max-rows` or
/// `--mcp-max-rows`). Absent and `0` are the default, a full page, as on
/// every list surface.
#[must_use]
pub fn page_rows(limit: Option<u64>, cap: usize) -> usize {
    match limit.and_then(|n| usize::try_from(n).ok()) {
        Some(n) if n > 0 && n <= cap => n,
        _ => cap,
    }
}

/// The first rows of a list TFPS limits, and whether TFPS holds more.
///
/// TFPS answers `log` and `dropped` with 50 rows unless it gets `--limit`,
/// and nothing in the answer says that rows were left out. So sipnab always
/// sends a limit, and always one row more than it shows: that row is `more`.
///
/// TFPS has no value for "every row": `--limit 0` answers none and `-1` is
/// refused (sippulse/tfps `984577dc`, run 2026-09-18). And sipnab never asks
/// for the whole log: `tfps_ctl` collects every row before it prints one,
/// which on a million-row log took 179 MB and 12.7 s (debug build) to fill a
/// page of 1,000.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TfpsPage<T> {
    /// The rows, at most as many as were asked for.
    pub rows: Vec<T>,
    /// Whether TFPS holds rows beyond these.
    pub more: bool,
}

/// The first TFPS release whose `tfps_ctl` has the JSON mode sipnab asks in.
///
/// sippulse/tfps#6 added `--json`; it merged into `master` on 2026-09-18
/// (merge commit `984577dc`). v0.3.0, published 2026-10-31, is the first tag
/// that contains that commit, and v0.2.1 and earlier reject the flag (checked
/// 2026-11-10 against the tags: `tfps_ctl.rs` names `--json` at v0.3.0 and
/// v0.3.1 and not at v0.2.1). [`JSON_MODE_HINT`], the peer notes in the docs
/// and `tests/peer_release_honesty_test.rs` all read this one value.
pub const JSON_MODE_SINCE: &str = "v0.3.0";

/// What an operator is told when `tfps_ctl` has no JSON mode.
///
/// sipnab asks every question with `--json`. TFPS gained that mode in
/// sippulse/tfps#6, and [`JSON_MODE_SINCE`] is the first release with it:
/// v0.2.1 and earlier reject the flag with `error: unknown option: --json`
/// and exit 2. This text said "in no tagged release yet" until 2026-11-10,
/// ten days after that release; `the_hint_names_the_release_that_has_the_json_mode`
/// in `tests/peer_release_honesty_test.rs` now holds it to the constant.
pub const JSON_MODE_HINT: &str = "this tfps_ctl has no JSON mode: TFPS gained --json in \
    sippulse/tfps#6, and v0.3.0 is the first release with it (v0.2.1 and earlier reject \
    it); install TFPS v0.3.0 or later, https://github.com/sippulse/tfps";

/// The first TFPS release whose `tfps_ctl` has the `dropped` subcommand.
///
/// sippulse/tfps#15 added it (commit `18609bcd`, 2026-12-06). Checked
/// 2026-12-30 with the released programs: v0.4.0 answers, and v0.3.1 says
/// `error: unknown command: dropped` and exits 1. [`DROPPED_HINT`] and the
/// docs name this value; `tests/peer_release_honesty_test.rs` holds them to
/// it.
pub const DROPPED_SINCE: &str = "v0.4.0";

/// What an operator is told when `tfps_ctl` has no `dropped` subcommand:
/// [`DROPPED_SINCE`] is the first release with it.
pub const DROPPED_HINT: &str = "this tfps_ctl has no dropped subcommand: v0.4.0 is the first \
    TFPS release with it (v0.3.1 and earlier lack it); install TFPS v0.4.0 or later, \
    https://github.com/sippulse/tfps";

/// The hint for a peer that refused a question because it lacks the
/// capability sipnab asked for, or `None` for any other failure.
///
/// # Arguments
/// * `subcommand` - The subcommand sipnab ran, as [`TfpsCommand::subcommand`]
///   names it.
/// * `stderr` - The peer's standard error, verbatim.
///
/// # Returns
/// [`JSON_MODE_HINT`] when the peer rejected `--json`, [`DROPPED_HINT`] when
/// it does not know `dropped`, and `None` otherwise. The peer's own words stay
/// in the error either way; this only adds what to do about them, and only for
/// the two gaps it can name, so a hint never points at the wrong cause.
pub fn peer_capability_hint(subcommand: &str, stderr: &str) -> Option<&'static str> {
    if stderr.contains("unknown option: --json") {
        Some(JSON_MODE_HINT)
    } else if subcommand == "dropped" && stderr.contains("unknown command: dropped") {
        Some(DROPPED_HINT)
    } else {
        None
    }
}

impl TfpsError {
    /// Whether `tfps_ctl` ran: every error but [`Self::Spawn`].
    ///
    /// A peer that ran may have acted before whatever went wrong with its
    /// answer -- a timeout, a non-zero exit with no result, output sipnab
    /// cannot read or too much of it -- so for a command that changes TFPS the
    /// effect is unknown, not absent. Only a peer that never started is known
    /// to have done nothing.
    #[must_use]
    pub fn ran(&self) -> bool {
        !matches!(self, Self::Spawn { .. })
    }
}

impl fmt::Display for TfpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { ctl, error } => {
                write!(f, "cannot run {}: {error}", ctl.display())
            }
            Self::Failed {
                ctl,
                subcommand,
                status,
                stderr,
            } => {
                let status =
                    status.map_or_else(|| "a signal".to_string(), |s| format!("status {s}"));
                write!(f, "{} {subcommand} exited with {status}", ctl.display())?;
                // Before the peer's own words, not after: a tfps_ctl without
                // --json follows its one-line error with the whole usage text,
                // and a hint after that is the line nobody reads.
                if let Some(hint) = peer_capability_hint(subcommand, stderr) {
                    write!(f, " ({hint})")?;
                }
                write!(f, ": {}", stderr.trim_end())
            }
            Self::Unparseable {
                ctl,
                subcommand,
                what,
            } => write!(
                f,
                "{} {subcommand} answered something this sipnab cannot read: {what}. sipnab reads \
                 the JSON contract of sippulse/tfps e7ee57a (2026-09-16) and later, where every \
                 time is epoch seconds; a tfps_ctl built from that contract's draft wrote times, \
                 `expires` among them, as RFC 3339 strings",
                ctl.display()
            ),
            Self::TimedOut { ctl, after, stderr } => write!(
                f,
                "{} did not finish within {:.1}s and was stopped: {}",
                ctl.display(),
                after.as_secs_f64(),
                stderr.trim_end()
            ),
            Self::OutputTooLarge { ctl, cap } => write!(
                f,
                "{} wrote more than {cap} bytes of output; sipnab stopped reading",
                ctl.display()
            ),
        }
    }
}

impl std::error::Error for TfpsError {}

/// What one bounded run of the peer produced.
struct Ran {
    /// The exit status; `None` when a signal ended it.
    status: Option<i32>,
    /// Standard output, lossily decoded.
    stdout: String,
    /// Standard error, lossily decoded.
    stderr: String,
}

/// Run `ctl` with `argv`, capture both streams, and stop it at `timeout`.
///
/// Both streams are drained on their own threads so a peer that fills one
/// pipe cannot block on the other, and each read stops at
/// [`MAX_OUTPUT_BYTES`].
///
/// On Unix the peer runs in its own process group and a timeout kills the
/// group, not just the peer: `tfps_ctl` may itself be a shell wrapper, and
/// killing the shell alone leaves whatever it started holding the pipe --
/// so the reader would wait on a grandchild for as long as it chose to run.
/// For the same reason the timeout path reads what the peer wrote so far
/// without waiting for the pipe to close.
fn run_bounded(ctl: &Path, argv: &[OsString], timeout: Duration) -> Result<Ran, TfpsError> {
    let mut command = Command::new(ctl);
    command
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = spawn_waiting_out_etxtbsy(&mut command).map_err(|error| TfpsError::Spawn {
        ctl: ctl.to_path_buf(),
        error,
    })?;

    let stdout = child.stdout.take().map(drain_in_background);
    let stderr = child.stderr.take().map(drain_in_background);

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= timeout => {
                // Stopped rather than abandoned: a child left running would
                // keep the pipes open, and the reader threads with them.
                stop_tree(&mut child);
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => {
                stop_tree(&mut child);
                return Err(TfpsError::Spawn {
                    ctl: ctl.to_path_buf(),
                    error,
                });
            }
        }
    };

    let Some(status) = status else {
        let err = stderr.map_or_else(String::new, Drained::after_stop);
        return Err(TfpsError::TimedOut {
            ctl: ctl.to_path_buf(),
            after: timeout,
            stderr: err,
        });
    };

    let (out, out_overflowed) = stdout.map_or((String::new(), false), Drained::finish);
    let (err, _) = stderr.map_or((String::new(), false), Drained::finish);
    if out_overflowed {
        return Err(TfpsError::OutputTooLarge {
            ctl: ctl.to_path_buf(),
            cap: MAX_OUTPUT_BYTES,
        });
    }
    Ok(Ran {
        status: status.code(),
        stdout: out,
        stderr: err,
    })
}

/// Longest sipnab waits for an executable that is open for writing.
///
/// `ETXTBSY` is a moment, not a state: the installer that just wrote
/// `tfps_ctl` is closing it, or a child forked by another thread of THIS
/// process inherited the write descriptor and has not exec'd yet -- the
/// ordinary fork/exec race on Linux, and the one the test suite hits when
/// two tests write their fakes at once. A file still busy after this is
/// reported as the spawn failure it is.
///
/// Neither moment is bounded by anything but the scheduler, and the half
/// second this used to be ran out on a loaded host. With the load average
/// between 105 and 270, a write handle let go of after 50 ms still failed
/// the spawn with `ETXTBSY` in 6 to 49 runs of 300 when this process held
/// it, and in 9 to 17 of 300 when another process did. Against five
/// seconds, none of 300 did either way. Five seconds costs nothing when the
/// file is free, which is every spawn but these, and only delays the report
/// of a file that really is held open.
const ETXTBSY_PATIENCE: Duration = Duration::from_secs(5);

/// Longest the timeout path waits for a stopped peer's stderr to close.
const STOPPED_PIPE_GRACE: Duration = Duration::from_secs(2);

/// Spawn `command`, waiting out a transient `ETXTBSY`.
fn spawn_waiting_out_etxtbsy(command: &mut Command) -> std::io::Result<std::process::Child> {
    let started = Instant::now();
    loop {
        match command.spawn() {
            Err(e)
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && started.elapsed() < ETXTBSY_PATIENCE =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// Stop the peer and everything it started.
fn stop_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        // The child is its own group leader (see `run_bounded`), so its pid
        // names the group; a negative pid kills every member.
        let group = rustix::process::Pid::from_child(child);
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// A pipe being read on its own thread.
///
/// The bytes live behind a lock the reader appends to, so the timeout path
/// can take a snapshot without waiting for the pipe to close.
struct Drained {
    /// What has been read so far, and whether the cap was hit.
    buf: std::sync::Arc<std::sync::Mutex<(Vec<u8>, bool)>>,
    /// The reader, joined only when the peer has exited.
    reader: std::thread::JoinHandle<()>,
}

impl Drained {
    /// Everything read so far, lossily decoded, without waiting.
    fn snapshot(&self) -> String {
        let guard = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&guard.0).into_owned()
    }

    /// What the peer wrote before it was stopped, lossily decoded.
    ///
    /// Waits for the reader to reach the end of the pipe, which it does as
    /// soon as the group kill has closed every write end: the bytes the peer
    /// wrote are already in the pipe, but the reader thread may not have been
    /// scheduled to read them, and a snapshot taken at once lost them (an
    /// empty stderr in 3 runs of 300 with the load average near 180).
    ///
    /// Not joined outright: a grandchild that survived the group kill (a
    /// different group, a different user) would hold the pipe open, and this
    /// must return regardless. After [`STOPPED_PIPE_GRACE`] it takes what was
    /// read.
    fn after_stop(self) -> String {
        let started = Instant::now();
        while !self.reader.is_finished() && started.elapsed() < STOPPED_PIPE_GRACE {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.snapshot()
    }

    /// Wait for the pipe to close and hand back everything, lossily decoded,
    /// with whether the cap was hit.
    fn finish(self) -> (String, bool) {
        let _ = self.reader.join();
        let guard = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (String::from_utf8_lossy(&guard.0).into_owned(), guard.1)
    }
}

/// Read `pipe` to its end, or to [`MAX_OUTPUT_BYTES`], on its own thread.
fn drain_in_background<R: Read + Send + 'static>(mut pipe: R) -> Drained {
    let buf = std::sync::Arc::new(std::sync::Mutex::new((Vec::new(), false)));
    let shared = std::sync::Arc::clone(&buf);
    let reader = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    let mut guard = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.0.len() + n > MAX_OUTPUT_BYTES {
                        guard.1 = true;
                        return;
                    }
                    guard.0.extend_from_slice(&chunk[..n]);
                }
            }
        }
    });
    Drained { buf, reader }
}

/// Parse one JSON object.
///
/// # Errors
///
/// A message naming what was wrong, for [`TfpsError::Unparseable`].
fn parse_object<T: for<'de> Deserialize<'de>>(text: &str) -> Result<T, String> {
    serde_json::from_str(text.trim())
        .map_err(|e| crate::json_error::problem(&e))
        .map_err(|e| format!("not the agreed JSON object: {e}"))
}

/// Parse JSON Lines: one object per line, blank lines skipped.
///
/// A line that does not parse is an error rather than a skipped row, for the
/// reason the label harness gives: an answer quietly missing rows describes a
/// smaller world than the peer reported.
///
/// # Errors
///
/// A message naming the line, for [`TfpsError::Unparseable`].
fn parse_lines<T: for<'de> Deserialize<'de>>(text: &str) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row = serde_json::from_str(line)
            .map_err(|e| crate::json_error::problem(&e))
            .map_err(|e| format!("line {}: {e}", i + 1))?;
        out.push(row);
    }
    Ok(out)
}

/// Parse the one action line `ban <ip>` or `unban <ip>` prints.
///
/// sipnab names one address per call, so TFPS answers one line. More than
/// one would mean sipnab and TFPS disagree about what was asked, and that is
/// reported rather than resolved by picking a line.
///
/// # Errors
///
/// A message naming what was wrong, for [`TfpsError::Unparseable`].
fn parse_action(text: &str) -> Result<TfpsAction, String> {
    let mut rows: Vec<TfpsAction> = parse_lines(text)?;
    match rows.len() {
        1 => Ok(rows.remove(0)),
        0 => Err("no result line".to_string()),
        n => Err(format!("{n} result lines for one address")),
    }
}

// ── The contract ─────────────────────────────────────────────────────

/// `tfps_ctl status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsStatus {
    /// `active` when bans reach the firewall, `inactive` when no block map
    /// could be opened -- and the reason for that goes to TFPS's stderr.
    pub enforcement: String,
    /// How the firewall is driven, in TFPS's vocabulary (`native`, ...);
    /// `null` when it could not look.
    pub mode: Option<String>,
    /// The interface enforcement applies to; `null` when unknown.
    pub interface: Option<String>,
    /// Which enforcement plane TFPS is editing, in its own words -- `own map
    /// id 59`, `pinned map <path>`, `shared map <path>`. `null` when no map
    /// could be opened. This is the one enforcement fact `tfps_ctl` can see
    /// for itself: it opens the block map, not the XDP program, which is why
    /// `mode` and `interface` above are usually `null` beside it.
    pub map: Option<String>,
    /// Sources blocked at this moment.
    pub blocked_now: u64,
    /// Learned pairs at the last checkpoint; `null` when the database could
    /// not be read. Equal to `peers` on a released TFPS -- `Store::totals`
    /// counts one column twice -- so do not read them as two facts.
    pub pairs: Option<u32>,
    /// Learned peers at the last checkpoint; `null` when unreadable. See
    /// `pairs`.
    pub peers: Option<u32>,
    /// Epoch seconds of the newest learned row, so a reader can judge how
    /// stale the snapshot is; `null` before the first checkpoint.
    pub last_checkpoint: Option<u32>,
    /// The database TFPS answered from.
    pub db: String,
    /// The TFPS version.
    pub version: String,
}

/// One row of `tfps_ctl banned --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsBanned {
    /// The condemned source.
    pub ip: String,
    /// Why it was condemned, in TFPS's own vocabulary -- the `block_log`
    /// column, the `REASON` its human view prints. `apiban` with detail
    /// `feed` when the address came from the feed rather than the perimeter;
    /// `null` when the block predates the audit row that would say.
    pub reason: Option<String>,
    /// What the reason saw. For `user-agent` this is the sender's own text.
    /// `null` when unknown.
    pub detail: Option<String>,
    /// When the ban began, epoch seconds; `null` when unknown.
    pub first_seen: Option<u64>,
    /// When it lapses, epoch seconds; `null` for a ban that does not.
    pub expires: Option<u64>,
    /// Whether the firewall holds it, or TFPS is only observing.
    pub enforced: bool,
}

/// One row of `tfps_ctl dropped --json`: what a blocked source kept sending.
///
/// The shape TFPS has given since v0.4.0, its first release with `dropped`.
/// TFPS writes these rows at its checkpoint, every five minutes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsDropped {
    /// The blocked source.
    pub ip: String,
    /// Packets the XDP program dropped from it: the kernel's exact count.
    pub drops: u64,
    /// Drop events the XDP program reported: a sample, the first few drops
    /// per source per second.
    pub events: u64,
    /// When the first drop was seen, epoch seconds.
    pub first_seen: u64,
    /// When the latest drop was seen, epoch seconds.
    pub last_seen: u64,
    /// Destination port of the latest drop.
    pub last_port: u16,
    /// Payload length of the latest drop, in bytes.
    pub last_len: u16,
    /// Transport of the latest drop, in TFPS's words (`udp`, `tcp`).
    pub last_proto: String,
    /// Request line of the latest sampled drop -- the sender's own text;
    /// empty when none was sampled.
    pub last_line: String,
    /// Why the source is blocked, as `tfps_ctl banned` explains it (`manual`,
    /// `apiban`, or the perimeter rule); `null` when nothing explains it.
    pub reason: Option<String>,
    /// What that reason saw; for `user-agent` the sender's own text. `null`
    /// with `reason`.
    pub detail: Option<String>,
    /// Who placed a manual ban; absent for every other reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One row of `tfps_ctl log --json`: a verdict about one source.
///
/// The same shape `tests/fixtures/tfps-labels-golden.jsonl` pins for the
/// label harness, which reads it structurally rather than through this type
/// for the reason its header gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsLabel {
    /// The source the disposition is about.
    pub ip: String,
    /// Why it was reached, in TFPS's own vocabulary -- the `block_log`
    /// column, the `REASON` its human view prints.
    pub reason: String,
    /// What the reason saw.
    pub detail: String,
    /// Unix seconds when the verdict was reached.
    pub first_seen: u64,
    /// Unix seconds when a block lapses; `0` for never; `null` when nothing
    /// was blocked.
    pub expires: Option<i64>,
    /// Unix seconds when an operator lifted the block, when one did.
    pub unbanned_at: Option<u64>,
    /// Whether the firewall held it.
    pub enforced: bool,
    /// What TFPS did about it, from `CONTEXT.md`'s disposition vocabulary:
    /// `ignore`, `exempt`, `would-block`, `block`. A released TFPS only ever
    /// writes `block`, because `block_log` has no column for the rest.
    pub disposition: String,
}

/// `tfps_ctl ban --json`, `unban --json`, and every line `ingest` answers
/// with: what TFPS did about one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsAction {
    /// The address, or `null` when the input did not name a valid one.
    pub ip: Option<String>,
    /// `ban` or `unban`.
    pub action: String,
    /// Whether the firewall was written. False for a refusal and a dry run.
    pub applied: bool,
    /// Why not, in TFPS's own vocabulary: `local` (an address of the host
    /// itself), `declared` (an operator `ignoreip` entry), `kernel` (the map
    /// write failed -- enforcement is broken, not policy), `not-blocked` for
    /// an unban that found nothing. `null` when it was applied.
    pub refused: Option<String>,
    /// When the block lapses, epoch seconds; `null` for never, for an unban,
    /// and for anything refused.
    pub expires: Option<u64>,
    /// Who asked: `operator` for the two commands, `sipnab` for `ingest`.
    pub source: String,
}

// ── What both doors answer with ───────────────────────────────────────

/// `tfps_status`'s answer, on every surface.
///
/// One type, serialized by the MCP tool and the REST route alike, so the two
/// doors cannot drift apart. `installed: false` carries `reason` and nothing
/// else; `installed: true` carries which executable answered and its answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsStatusAnswer {
    /// Whether a `tfps_ctl` was found to ask.
    pub installed: bool,
    /// Why not, when `installed` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The executable that answered, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tfps_ctl: Option<String>,
    /// What it said, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<TfpsStatus>,
}

impl From<Reply<TfpsStatus>> for TfpsStatusAnswer {
    fn from(reply: Reply<TfpsStatus>) -> Self {
        match reply {
            Reply::NotInstalled { reason } => Self {
                installed: false,
                reason: Some(reason),
                tfps_ctl: None,
                status: None,
            },
            Reply::Answered { ctl, value } => Self {
                installed: true,
                reason: None,
                tfps_ctl: Some(ctl.display().to_string()),
                status: Some(value),
            },
        }
    }
}

/// A list answer -- `tfps_banned`, `tfps_dropped`, `tfps_labels` -- bounded
/// by the door's row cap.
///
/// The rows sit under `rows`, beside `total` (how many TFPS holds, when that
/// is known), `returned` (how many are here) and `truncated`, the same page
/// shape every list-style tool on the MCP surface answers with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsListAnswer<T> {
    /// Whether a `tfps_ctl` was found to ask.
    pub installed: bool,
    /// Why not, when `installed` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The executable that answered, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tfps_ctl: Option<String>,
    /// The rows, at most the door's row cap of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<T>>,
    /// How many rows TFPS holds. Absent when `tfps_labels` or
    /// `tfps_dropped` is truncated: TFPS then holds more than `returned`, and
    /// its answer does not say how many.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,
    /// Rows in `rows`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returned: Option<usize>,
    /// Whether TFPS holds rows that are not here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

impl<T> TfpsListAnswer<T> {
    /// The answer of a list TFPS limits: `total` only when these are all.
    #[must_use]
    pub fn page(reply: Reply<TfpsPage<T>>) -> Self {
        match reply {
            Reply::NotInstalled { reason } => Self::not_installed(reason),
            Reply::Answered { ctl, value } => {
                let total = (!value.more).then_some(value.rows.len());
                Self::answered(&ctl, value.rows, total)
            }
        }
    }

    /// The answer without a peer: why there is none, and nothing else.
    fn not_installed(reason: String) -> Self {
        Self {
            installed: false,
            reason: Some(reason),
            tfps_ctl: None,
            rows: None,
            total: None,
            returned: None,
            truncated: None,
        }
    }

    /// `rows` of the `total` TFPS holds; `None` is more than these.
    fn answered(ctl: &Path, rows: Vec<T>, total: Option<usize>) -> Self {
        Self {
            installed: true,
            reason: None,
            tfps_ctl: Some(ctl.display().to_string()),
            total,
            returned: Some(rows.len()),
            truncated: Some(total != Some(rows.len())),
            rows: Some(rows),
        }
    }

    /// Bound `reply`'s rows to `cap`. For a list TFPS prints whole, such as
    /// `banned`, so `total` is always known.
    ///
    /// # Arguments
    ///
    /// * `reply` — the peer's answer.
    /// * `cap` — the door's row ceiling (`--mcp-max-rows`, `--api-max-rows`).
    #[must_use]
    pub fn bounded(reply: Reply<Vec<T>>, cap: usize) -> Self {
        match reply {
            Reply::NotInstalled { reason } => Self::not_installed(reason),
            Reply::Answered { ctl, mut value } => {
                let total = value.len();
                value.truncate(cap);
                Self::answered(&ctl, value, Some(total))
            }
        }
    }
}

/// `tfps_ban`'s and `tfps_unban`'s answer, on every surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct TfpsActionAnswer {
    /// Whether a `tfps_ctl` was found to ask.
    pub installed: bool,
    /// Why not, when `installed` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The executable that answered, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tfps_ctl: Option<String>,
    /// What TFPS did, when it was asked -- a refusal included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<TfpsAction>,
}

impl From<Reply<TfpsAction>> for TfpsActionAnswer {
    fn from(reply: Reply<TfpsAction>) -> Self {
        match reply {
            Reply::NotInstalled { reason } => Self {
                installed: false,
                reason: Some(reason),
                tfps_ctl: None,
                action: None,
            },
            Reply::Answered { ctl, value } => Self {
                installed: true,
                reason: None,
                tfps_ctl: Some(ctl.display().to_string()),
                action: Some(value),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pipe whose bytes arrive late and then close, the way a stopped
    /// peer's stderr does when the reader thread has not yet been scheduled:
    /// the bytes are in the pipe, and the reader has not read them.
    struct LateThenClosed {
        bytes: Option<&'static [u8]>,
    }

    impl Read for LateThenClosed {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.bytes.take() {
                Some(bytes) => {
                    std::thread::sleep(Duration::from_millis(200));
                    buf[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                None => Ok(0),
            }
        }
    }

    /// A pipe that hands over its bytes and then stays open, the way one held
    /// by a grandchild that survived the group kill does. It closes when the
    /// test drops the sender.
    struct HeldOpen {
        bytes: Option<&'static [u8]>,
        until: std::sync::mpsc::Receiver<()>,
    }

    impl Read for HeldOpen {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(bytes) = self.bytes.take() {
                buf[..bytes.len()].copy_from_slice(bytes);
                return Ok(bytes.len());
            }
            let _ = self.until.recv();
            Ok(0)
        }
    }

    /// What the peer wrote before the timeout stopped it reaches the error,
    /// however far behind the reader thread is. With the load average near
    /// 180, `a_peer_that_hangs_is_stopped_and_reported` got an empty
    /// stderr back in 3 runs of 300: the peer had written it, the reader had
    /// not yet read it, and the timeout path took only what had been read.
    #[test]
    fn the_stderr_written_before_the_stop_is_kept() {
        let drained = drain_in_background(LateThenClosed {
            bytes: Some(b"still opening the database\n"),
        });
        assert_eq!(drained.after_stop(), "still opening the database\n");
    }

    /// A pipe a survivor holds open does not hold the answer: the timeout
    /// path returns once [`STOPPED_PIPE_GRACE`] has passed, with what was
    /// read.
    #[test]
    fn a_pipe_held_open_by_a_survivor_does_not_hold_the_answer() {
        let (release, until) = std::sync::mpsc::channel();
        let drained = drain_in_background(HeldOpen {
            bytes: Some(b"partial"),
            until,
        });
        let started = Instant::now();
        let text = drained.after_stop();
        let waited = started.elapsed();
        drop(release);
        assert!(
            waited >= STOPPED_PIPE_GRACE,
            "returned after {waited:?}, before the grace ran out, with the pipe still open"
        );
        assert!(
            waited < STOPPED_PIPE_GRACE + Duration::from_secs(30),
            "waited {waited:?} on a pipe that never closes"
        );
        assert_eq!(text, "partial");
    }
}
