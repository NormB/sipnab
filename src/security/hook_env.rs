// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What an exec hook command starts with: its environment and its three
//! standard streams.
//!
//! `--on-dialog-exec`, `--on-quality-exec` and `--alert-exec` run an
//! operator's command through `sh -c`. Each command starts with an empty
//! environment, then the variables [`HookEnv`] kept from sipnab's own, then
//! the `SIPNAB_*` variables of the event. sipnab's own environment can hold
//! secrets (`SIPNAB_API_KEY`, `SIPNAB_MCP_TOKEN`, `SIPNAB_ARCHIVE_PASSWORD`,
//! a cloud credential), and a hook used to inherit every one of them.
//!
//! A hook reads nothing from standard input, which can hold a capture, a key
//! or an MCP client's requests. Where sipnab answers an MCP client on standard
//! output, a hook's output goes to standard error, so a command that echoes a
//! captured header cannot write a message on that wire.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::process::{Command, Stdio};

use crate::capture::input_limits::InputLimit;
use crate::text::floor_char_boundary;

/// Variables every hook keeps from sipnab's environment, besides the
/// [`KEPT_PREFIX`] locale variables.
pub const KEPT_VARS: &[&str] = &["PATH", "HOME", "LANG", "TZ"];

/// The prefix of the locale variables every hook keeps (`LC_ALL`,
/// `LC_CTYPE`, ...).
pub const KEPT_PREFIX: &str = "LC_";

/// The variable that names what sipnab shortened for one event, separated by
/// spaces: `SIPNAB_CALL_ID`, or `SIPNAB_JSON.call_id` for a field of a record.
/// Set only when something was.
pub const SHORTENED_VAR: &str = "SIPNAB_SHORTENED";

/// The most bytes one variable of an event takes, its name included. Well
/// under what a system accepts for one variable, and low enough that all the
/// variables of an event together stay under what it accepts for a command.
const MAX_VARIABLE_BYTES: usize = 96 * 1024;

/// How long each string of a record may stay, tried in turn until the record
/// fits.
const RECORD_STRING_BYTES: [usize; 3] = [4096, 512, 64];

/// The variables a hook starts with, read once from sipnab's environment.
///
/// Read once, at startup, so a spawn allocates nothing for it and every hook
/// of a run sees the same values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEnv {
    /// Name and value of each kept variable, in the environment's order.
    vars: Vec<(OsString, OsString)>,
    /// Whether a hook's standard output goes to sipnab's standard error,
    /// because sipnab's standard output is an MCP wire.
    output_to_stderr: bool,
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
            output_to_stderr: false,
        }
    }

    /// Send a hook's standard output to sipnab's standard error when
    /// `stdout_is_wire`: sipnab writes MCP messages on its own.
    #[must_use]
    pub fn with_stdout_as_wire(mut self, stdout_is_wire: bool) -> Self {
        self.output_to_stderr = stdout_is_wire;
        self
    }

    /// The command that runs `shell` through `sh -c` for one event, with the
    /// kept variables and then `event`'s.
    ///
    /// The one place a hook command is built, so no hook can start with
    /// sipnab's standard input or miss a rule about its variables. A captured
    /// value cannot keep the command from starting: a byte that a variable
    /// cannot hold becomes U+FFFD, and a value over `MAX_VARIABLE_BYTES` is
    /// shortened, counted, and named in [`SHORTENED_VAR`].
    pub fn command<'a, V: AsRef<str>>(
        &self,
        shell: &str,
        event: impl IntoIterator<Item = (&'a str, V)>,
    ) -> Command {
        let mut command = Command::new("sh");
        command.arg("-c").arg(shell).stdin(Stdio::null());
        if self.output_to_stderr {
            command.stdout(std::io::stderr());
        }
        command.env_clear();
        command.envs(self.vars.iter().map(|(name, value)| (name, value)));
        let mut shortened = Vec::new();
        for (name, value) in event {
            let mut value = Cow::Borrowed(value.as_ref());
            if value.contains('\0') {
                value = Cow::Owned(value.replace('\0', "\u{fffd}"));
            }
            let room = MAX_VARIABLE_BYTES - name.len();
            if value.len() > room {
                value = Cow::Owned(if name.ends_with("_JSON") {
                    shorten_record(name, &value, room, &mut shortened)
                } else {
                    shortened.push(name.to_string());
                    value[..floor_char_boundary(&value, room)].to_owned()
                });
            }
            command.env(name, value.as_ref());
        }
        if !shortened.is_empty() {
            let shortened = shortened.join(" ");
            if let Some(total) = InputLimit::HookValues.note_warning_due() {
                tracing::warn!(
                    "{total} event(s) had a value too long for a hook's environment, and their \
                     hooks got it shortened; the latest: {shortened}"
                );
            }
            command.env(SHORTENED_VAR, shortened);
        }
        command
    }
}

/// `json` in at most `room` bytes, still JSON: its strings are shortened, never
/// the text around them. Empty when that is not enough.
///
/// Adds to `shortened` each field of the record that lost something, or `name`
/// alone for an empty value.
fn shorten_record(name: &str, json: &str, room: usize, shortened: &mut Vec<String>) -> String {
    if let Ok(serde_json::Value::Object(mut record)) = serde_json::from_str(json) {
        for most in RECORD_STRING_BYTES {
            let mut fields = Vec::new();
            for (field, value) in &mut record {
                if shorten_strings(value, most) {
                    fields.push(format!("{name}.{field}"));
                }
            }
            // A string over an earlier length is over this one too, so the
            // last round names every field.
            let short = serde_json::to_string(&record).unwrap_or_default();
            if !short.is_empty() && short.len() <= room {
                shortened.append(&mut fields);
                return short;
            }
        }
    }
    shortened.push(name.to_string());
    String::new()
}

/// Cut every string in `value` to at most `most` bytes, at a character
/// boundary. Returns whether one was longer.
fn shorten_strings(value: &mut serde_json::Value, most: usize) -> bool {
    use serde_json::Value;
    match value {
        Value::String(text) if text.len() > most => {
            text.truncate(floor_char_boundary(text, most));
            true
        }
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |cut, item| shorten_strings(item, most) | cut),
        Value::Object(fields) => fields
            .values_mut()
            .fold(false, |cut, field| shorten_strings(field, most) | cut),
        _ => false,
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
        let mut command = hook.command("env", [("SIPNAB_CALL_ID", "c1")]);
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

    /// The command starts whatever a value holds, and sees the value with the
    /// byte replaced that a variable cannot hold.
    #[test]
    fn a_nul_in_a_value_does_not_stop_the_command() -> Result<(), Box<dyn std::error::Error>> {
        let hook = HookEnv::from_vars(env(&[("PATH", "/usr/bin:/bin")]), &[]);
        let out = hook
            .command("printf %s \"$SIPNAB_FROM\"", [("SIPNAB_FROM", "a\0b")])
            .output()?;
        assert_eq!(
            String::from_utf8(out.stdout)?,
            "a\u{fffd}b",
            "the command did not see the whole value"
        );
        Ok(())
    }

    /// No event keeps its command from starting by its size: six long values
    /// at once still start it, each is named, and a record stays JSON.
    #[test]
    fn long_values_do_not_stop_the_command() -> Result<(), Box<dyn std::error::Error>> {
        let hook = HookEnv::from_vars(env(&[("PATH", "/usr/bin:/bin")]), &[]);
        let long = "\u{1}é".repeat(100_000);
        for name in ["SIPNAB_JSON", "SIPNAB_STREAM_JSON"] {
            let record =
                serde_json::json!({"call_id": long, "codecs": [long, "PCMU"], "state": "InCall"})
                    .to_string();
            let mut command = None;
            let counted = InputLimit::HookValues.counted_during(|| {
                command = Some(hook.command(
                    &format!("printf '%s\\n' \"$SIPNAB_SHORTENED\" \"${name}\""),
                    [
                        ("SIPNAB_CALL_ID", &long),
                        ("SIPNAB_FROM", &long),
                        ("SIPNAB_TO", &long),
                        ("SIPNAB_STATE", &long),
                        ("SIPNAB_METHOD", &long),
                        (name, &record),
                    ],
                ));
            });
            assert_eq!(counted, 1, "one event is one count");
            let out = String::from_utf8(command.ok_or("no command")?.output()?.stdout)?;
            let (shortened, json) = out.split_once('\n').ok_or("two lines")?;
            assert_eq!(
                shortened,
                format!(
                    "SIPNAB_CALL_ID SIPNAB_FROM SIPNAB_TO SIPNAB_STATE SIPNAB_METHOD \
                     {name}.call_id {name}.codecs"
                ),
                "each shortened variable and field is named"
            );
            let record: serde_json::Value = serde_json::from_str(json)?;
            assert_eq!(record["state"], "InCall", "a short string is whole");
            assert_eq!(record["codecs"][1], "PCMU", "in a list too");
            let kept = record["call_id"].as_str().ok_or("no call_id")?;
            assert!(
                kept.len() > 1000 && long.starts_with(kept),
                "the record keeps the start of a long string: {} bytes",
                kept.len()
            );
        }
        Ok(())
    }

    /// A record that is too long without a long string is empty, never cut.
    #[test]
    fn a_record_that_cannot_be_shortened_is_empty() -> Result<(), Box<dyn std::error::Error>> {
        let hook = HookEnv::from_vars(env(&[("PATH", "/usr/bin:/bin")]), &[]);
        let record = serde_json::json!({"ports": vec![5060; 40_000]}).to_string();
        let out = hook
            .command(
                "printf '%s|%s' \"$SIPNAB_JSON\" \"$SIPNAB_SHORTENED\"",
                [("SIPNAB_JSON", record)],
            )
            .output()?;
        assert_eq!(
            String::from_utf8(out.stdout)?,
            "|SIPNAB_JSON",
            "the record is empty, and named"
        );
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
