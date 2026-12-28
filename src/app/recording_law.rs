// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The notice a run prints when it keeps, writes, decrypts or moves call
//! audio or call content: the law regulates that, and whoever runs sipnab is
//! responsible for determining that their capture is lawful.
//!
//! - It goes to stderr, never to stdout, so no machine-readable output
//!   carries it.
//! - It is printed once for each user. A file under the XDG state directory
//!   records that it was printed.
//! - `SIPNAB_RECORDING_LAW_ACKNOWLEDGED` and `[capture]
//!   recording_law_acknowledged` stop it without that file. Neither makes a
//!   capture lawful, and the notice says so.
//! - A run that handles signaling alone prints nothing: [`capture_reason`]
//!   and [`command_reason`] list what a run has to do.
//!
//! `tests/recording_law_runtime_notice_test.rs` holds each of these.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::cli::Cli;
use crate::config::Config;

/// The page the notice names.
pub const PAGE_URL: &str = "https://sipnab.com/docs/recording-law/";

/// The environment variable that acknowledges the notice.
pub const ACK_ENV: &str = "SIPNAB_RECORDING_LAW_ACKNOWLEDGED";

/// The file, under `<state directory>/sipnab/`, whose presence says the
/// notice was printed for this user.
const SHOWN_FILE: &str = "recording-law-notice-shown";

/// What that file holds, for whoever finds it.
const SHOWN_TEXT: &str = "sipnab printed its notice that capturing or recording calls is regulated.\n\
     Delete this file to see the notice again.\n\
     https://sipnab.com/docs/recording-law/\n";

/// What a vCon command does with recorded calls, as the words that follow
/// "This run" in the notice, or `None` when the command line names none of
/// them. These commands run instead of a capture.
#[must_use]
pub fn command_reason(cli: &Cli) -> Option<&'static str> {
    if cli.vcon_forward_args.vcon_forward.is_some() {
        Some("delivers recorded calls to a store (--vcon-forward)")
    } else if cli.vcon_audio_fetch_args.vcon_audio_fetch.is_some() {
        Some("fetches a call's audio (--vcon-audio-fetch)")
    } else if !cli.vcon_fetch_args.vcon_fetch.is_empty() {
        Some("fetches a recorded call from a store (--vcon-fetch)")
    } else {
        None
    }
}

/// What a capture run does with call audio or call content, as the words
/// that follow "This run" in the notice, or `None` for a run the notice is
/// not for.
///
/// A run that reads signaling and measures RTP without keeping the payload
/// gets `None`. `tui` says the run opens the terminal UI, which keeps the
/// audio of the calls it shows so that it can play and save them.
#[must_use]
pub fn capture_reason(cli: &Cli, config: &Config, tui: bool) -> Option<String> {
    let tls = &cli.tls_args;
    let decrypts = [
        (tls.tls_key.is_some(), "--tls-key"),
        (tls.keylog.is_some(), "--keylog"),
        (tls.keylog_fd.is_some(), "--keylog-fd"),
        (tls.dtls_keylog.is_some(), "--dtls-keylog"),
        (tls.srtp_keys.is_some(), "--srtp-keys"),
        (tls.uprobe_tls, "--uprobe-tls"),
    ]
    .into_iter()
    .find_map(|(given, flag)| given.then_some(flag));
    let media = !cli.no_rtp(config);

    let found = if cli.call_query_args.export_audio.is_some() {
        "writes call audio to a file (--export-audio)".to_owned()
    } else if cli.mcp_args.retain_audio {
        "keeps call audio (--retain-audio)".to_owned()
    } else if super::batch::audio_retention_wanted(cli, config) {
        "keeps call audio for a [[vcon.rule]] or a [[vcon.enrich]] service".to_owned()
    } else if let Some(flag) = decrypts {
        format!("decrypts calls ({flag})")
    } else if cli.mcp_args.mcp_allow_tls_capture {
        "lets an MCP client read decrypted calls (--mcp-allow-tls-capture)".to_owned()
    } else if cli.capture_args.output.is_some() && media {
        "writes the packets it captures, call audio included, to a file (-O)".to_owned()
    } else if cli.capture_args.save_calls.is_some() && media {
        "writes the packets of the chosen calls, call audio included, to a file (--save-calls)"
            .to_owned()
    } else if tui && media {
        "opens the terminal UI, which keeps the audio of the calls it shows".to_owned()
    } else {
        return None;
    };
    Some(found)
}

/// The notice for a run that `does` (see [`capture_reason`]).
#[must_use]
pub fn notice(does: &str) -> String {
    format!(
        "sipnab: Check the law before you capture calls.\n  \
         This run {does}.\n  \
         Capturing or recording calls is regulated. You are responsible for determining\n  \
         that yours is lawful before you start: {PAGE_URL}\n  \
         That page is not legal advice. sipnab prints this notice once for each user.\n  \
         To acknowledge it, set {ACK_ENV}=1 in the environment\n  \
         or recording_law_acknowledged = true under [capture] in the config file.\n  \
         An acknowledgment stops the notice. It does not make a capture or a recording\n  \
         lawful."
    )
}

/// Whether `value`, the content of [`ACK_ENV`], is an acknowledgment: `1` or
/// `true`.
fn env_acknowledges(value: Option<OsString>) -> bool {
    value.is_some_and(|v| v == "1" || v == "true")
}

/// Whether the user has acknowledged the notice, in the environment or in
/// `config`.
fn acknowledged(config: &Config) -> bool {
    env_acknowledges(std::env::var_os(ACK_ENV))
        || config.capture.recording_law_acknowledged == Some(true)
}

/// Where the record that the notice was printed lives:
/// `$XDG_STATE_HOME/sipnab/`, else `~/.local/state/sipnab/`.
///
/// The environment is passed in, as `names_path_from` in `app::tui_mode`
/// takes it, so that both branches can be tested. The XDG Base Directory
/// Specification ignores a relative `XDG_STATE_HOME`, and so does this.
/// `None` when neither variable names an absolute directory: such a user has
/// nowhere to keep the record, and sees the notice on every run that calls
/// for it until they acknowledge it.
fn shown_file(xdg_state: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |v: OsString| Some(PathBuf::from(v)).filter(|p| p.is_absolute());
    let base = xdg_state
        .and_then(absolute)
        .or_else(|| home.and_then(absolute).map(|h| h.join(".local/state")))?;
    Some(base.join("sipnab").join(SHOWN_FILE))
}

/// Print the notice before a vCon command that [`command_reason`] names.
pub fn say_before_a_vcon_command(cli: &Cli, config: &Config) {
    if let Some(does) = command_reason(cli) {
        say_once(does, config);
    }
}

/// Print the notice before a capture run that [`capture_reason`] names.
pub fn say_before_a_capture(cli: &Cli, config: &Config, tui: bool) {
    if let Some(does) = capture_reason(cli, config, tui) {
        say_once(&does, config);
    }
}

/// Print the notice on stderr for a run that `does`, unless this user has
/// seen or acknowledged it, and record that it was printed.
///
/// Nothing here can stop a run. A stderr that cannot be written leaves no
/// record, so the next run tries again; a record that cannot be written
/// leaves the notice to be printed again.
fn say_once(does: &str, config: &Config) {
    use std::io::Write as _;
    if acknowledged(config) {
        return;
    }
    let record = shown_file(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"));
    if record.as_deref().is_some_and(std::path::Path::exists) {
        return;
    }
    if writeln!(std::io::stderr(), "{}", notice(does)).is_err() {
        return;
    }
    if let Some(record) = record {
        if let Some(dir) = record.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        // `write_new` creates the file and follows no link at its name, so a
        // link planted there is not written through.
        let _ = crate::new_file::write_new(&record, SHOWN_TEXT.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `XDG_STATE_HOME` is the state directory itself; `HOME` needs
    /// `.local/state` added. A relative or empty value names nothing.
    #[test]
    fn the_record_follows_the_xdg_state_directory() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            shown_file(os("/s"), os("/h")),
            Some(PathBuf::from("/s/sipnab/recording-law-notice-shown")),
            "an absolute XDG_STATE_HOME is the state directory, whatever HOME is"
        );
        assert_eq!(
            shown_file(None, os("/h")),
            Some(PathBuf::from(
                "/h/.local/state/sipnab/recording-law-notice-shown"
            )),
            "without XDG_STATE_HOME the record goes under HOME/.local/state"
        );
        for unusable in ["", "relative/state"] {
            assert_eq!(
                shown_file(os(unusable), os("/h")),
                Some(PathBuf::from(
                    "/h/.local/state/sipnab/recording-law-notice-shown"
                )),
                "XDG_STATE_HOME={unusable:?} must fall back to HOME"
            );
        }
        assert_eq!(
            shown_file(None, None),
            None,
            "with neither variable there is no place for the record"
        );
        assert_eq!(
            shown_file(os("state"), os("")),
            None,
            "a relative XDG_STATE_HOME and an empty HOME name no directory"
        );
    }

    /// Only `1` and `true` acknowledge: `0`, an empty value and a typo do not
    /// silence a legal notice.
    #[test]
    fn only_one_and_true_acknowledge() {
        let os = |s: &str| Some(OsString::from(s));
        assert!(env_acknowledges(os("1")), "1 is an acknowledgment");
        assert!(env_acknowledges(os("true")), "true is an acknowledgment");
        for no in ["", "0", "false", "yes", "TRUE "] {
            assert!(!env_acknowledges(os(no)), "{no:?} is not an acknowledgment");
        }
        assert!(
            !env_acknowledges(None),
            "an unset variable is not an acknowledgment"
        );
    }

    /// The notice says who is responsible, names the page and both
    /// acknowledgments, and says what an acknowledgment does not do.
    #[test]
    fn the_notice_names_the_page_and_what_an_acknowledgment_is_not() {
        let text = notice("keeps call audio (--retain-audio)");
        for part in [
            "Check the law before you capture calls.",
            "This run keeps call audio (--retain-audio).",
            "Capturing or recording calls is regulated.",
            "You are responsible for determining",
            PAGE_URL,
            "not legal advice",
            "SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1",
            "or recording_law_acknowledged = true under [capture]",
            "does not make a capture or a recording",
        ] {
            assert!(text.contains(part), "the notice lacks {part:?}:\n{text}");
        }
        assert!(
            text.lines().all(|l| l.chars().count() <= 80),
            "a line of the notice is wider than 80 columns:\n{text}"
        );
    }
}
