// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The environment an exec hook command starts with.
//!
//! `--on-dialog-exec`, `--on-quality-exec` and `--alert-exec` run an
//! operator's command through `sh -c`. Each command starts with an empty
//! environment, then the variables [`HookEnv`] kept from sipnab's own, then
//! the `SIPNAB_*` variables of the event. sipnab's own environment can hold
//! secrets (`SIPNAB_API_KEY`, `SIPNAB_MCP_TOKEN`, `SIPNAB_ARCHIVE_PASSWORD`,
//! a cloud credential), and a hook used to inherit every one of them.

use std::ffi::{OsStr, OsString};
use std::process::Command;

/// Variables every hook keeps from sipnab's environment, besides the
/// [`KEPT_PREFIX`] locale variables.
pub const KEPT_VARS: &[&str] = &["PATH", "HOME", "LANG", "TZ"];

/// The prefix of the locale variables every hook keeps (`LC_ALL`,
/// `LC_CTYPE`, ...).
pub const KEPT_PREFIX: &str = "LC_";

/// The variables a hook starts with, read once from sipnab's environment.
///
/// Read once, at startup, so a spawn allocates nothing for it and every hook
/// of a run sees the same values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEnv {
    /// Name and value of each kept variable, in the environment's order.
    vars: Vec<(OsString, OsString)>,
}

impl HookEnv {
    /// The kept variables of this process's environment: [`KEPT_VARS`], the
    /// `LC_*` variables and the variables `pass` names.
    #[must_use]
    pub fn from_process(pass: &[String]) -> Self {
        Self::from_vars(std::env::vars_os(), pass)
    }

    /// The kept variables of `vars`, by the rule of [`Self::from_process`].
    #[must_use]
    pub fn from_vars(
        vars: impl IntoIterator<Item = (OsString, OsString)>,
        pass: &[String],
    ) -> Self {
        Self {
            vars: vars
                .into_iter()
                .filter(|(name, _)| kept(name, pass))
                .collect(),
        }
    }

    /// Clear `command`'s environment and set the kept variables on it. The
    /// caller sets the event's `SIPNAB_*` variables after this.
    pub fn apply(&self, command: &mut Command) {
        command.env_clear();
        command.envs(self.vars.iter().map(|(name, value)| (name, value)));
    }
}

/// Whether a hook keeps the variable `name`.
fn kept(name: &OsStr, pass: &[String]) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    KEPT_VARS.contains(&name) || name.starts_with(KEPT_PREFIX) || pass.iter().any(|p| p == name)
}

/// Why `name` cannot be passed to a hook, or `None` when it can: a name is
/// a letter or `_`, then letters, digits and `_` (POSIX's portable form).
#[must_use]
pub fn name_problem(name: &str) -> Option<String> {
    let mut chars = name.chars();
    let starts_well = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if starts_well && chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        None
    } else {
        Some(format!(
            "{name:?} is not an environment variable name; give a letter or `_`, then letters, \
             digits and `_`"
        ))
    }
}

/// Which variables a hook keeps, and what a hook command actually sees.
#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn names(hook: &HookEnv) -> Vec<&str> {
        hook.vars.iter().filter_map(|(k, _)| k.to_str()).collect()
    }

    #[test]
    fn a_secret_in_the_environment_does_not_reach_a_hook() {
        let hook = HookEnv::from_vars(
            env(&[
                ("PATH", "/usr/bin"),
                ("SIPNAB_API_KEY", "secret"),
                ("HOME", "/root"),
                ("AWS_SECRET_ACCESS_KEY", "secret"),
                ("LC_ALL", "C.UTF-8"),
                ("LANG", "C"),
                ("TZ", "UTC"),
                ("LANGUAGE", "en"),
                ("XLC_FOO", "x"),
            ]),
            &[],
        );
        assert_eq!(
            names(&hook),
            ["PATH", "HOME", "LC_ALL", "LANG", "TZ"],
            "only the shipped list and LC_* are kept, in the environment's order"
        );
    }

    #[test]
    fn a_named_variable_passes_and_only_by_its_whole_name() {
        let hook = HookEnv::from_vars(
            env(&[
                ("VAULT_ADDR", "https://v"),
                ("VAULT_TOKEN", "t"),
                ("VAULT", "x"),
            ]),
            &["VAULT_ADDR".to_string()],
        );
        assert_eq!(
            names(&hook),
            ["VAULT_ADDR"],
            "a named variable passes by its exact name, never by prefix"
        );
    }

    /// Passing `FOO` passes `FOO` alone: never a longer name that starts
    /// with it, such as `FOOBAR` or `FOO_TOKEN`. `LC_` is the only prefix.
    #[test]
    fn a_named_variable_never_passes_a_longer_name() {
        let hook = HookEnv::from_vars(
            env(&[
                ("FOO", "1"),
                ("FOOBAR", "secret"),
                ("FOO_TOKEN", "secret"),
                ("XFOO", "secret"),
                ("LC_FOO", "C"),
            ]),
            &["FOO".to_string()],
        );
        assert_eq!(
            names(&hook),
            ["FOO", "LC_FOO"],
            "a passed name must not act as a prefix; only LC_* is matched by prefix"
        );
    }

    #[test]
    fn a_hook_command_sees_only_the_kept_variables() -> Result<(), Box<dyn std::error::Error>> {
        let hook = HookEnv::from_vars(
            env(&[
                ("PATH", "/usr/bin:/bin"),
                ("SIPNAB_API_KEY", "secret"),
                ("KEEP_ME", "1"),
            ]),
            &["KEEP_ME".to_string()],
        );
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg("env");
        hook.apply(&mut command);
        command.env("SIPNAB_CALL_ID", "c1");
        let out = String::from_utf8(command.output()?.stdout)?;
        let mut seen: Vec<&str> = out
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            // Variables the shell itself sets when they are missing.
            .filter(|k| !matches!(*k, "PWD" | "SHLVL" | "_" | "OLDPWD"))
            .collect();
        seen.sort_unstable();
        assert_eq!(seen, ["KEEP_ME", "PATH", "SIPNAB_CALL_ID"], "{out}");
        Ok(())
    }

    #[test]
    fn a_name_is_refused_unless_it_is_a_portable_variable_name() {
        for good in ["PATH", "_x", "VAULT_ADDR", "a1"] {
            assert_eq!(name_problem(good), None, "{good}");
        }
        for bad in ["", "1A", "A=B", "A B", "LC_*", "A-B", "É"] {
            assert!(name_problem(bad).is_some(), "{bad:?}");
        }
    }
}
