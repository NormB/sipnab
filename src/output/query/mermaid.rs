// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A call's ladder as a Mermaid `sequenceDiagram`.
//!
//! [`crate::mermaid`] draws it, with the notes MCP's `render_ladder` and the
//! browser analyzer show. `--export-mermaid` prints one call's diagram or
//! writes one file per call, and `GET /v1/dialogs/{call_id}/report` answers
//! with it for `format=mermaid`.

use std::collections::HashSet;
use std::path::Path;

use crate::output::ReportFormat;
use crate::sip::dialog::SipDialog;

/// One call's diagram.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CallDiagram {
    /// The version of this answer's shape.
    pub schema_version: u32,
    /// The call it draws.
    pub call_id: String,
    /// The Mermaid source.
    pub mermaid: String,
}

/// The files one run wrote.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WrittenDiagrams {
    /// The version of this answer's shape.
    pub schema_version: u32,
    /// The directory the files are in.
    pub directory: String,
    /// One entry per call, in the order of the calls.
    pub diagrams: Vec<WrittenDiagram>,
}

/// One call's file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WrittenDiagram {
    /// The call it draws.
    pub call_id: String,
    /// The name of its file in the directory.
    pub file: String,
}

/// The diagram of `dialog`.
#[must_use]
pub fn diagram(dialog: &SipDialog) -> CallDiagram {
    CallDiagram {
        schema_version: 1,
        call_id: dialog.call_id.clone(),
        mermaid: crate::mermaid::messages_diagram(&dialog.messages, dialog.timing.pdd_ms()),
    }
}

/// The diagram as text: its source, in a fenced block under `--markdown`,
/// which a Markdown viewer draws.
#[must_use]
pub fn render(answer: &CallDiagram, format: ReportFormat) -> String {
    let source = &answer.mermaid;
    match format {
        ReportFormat::Markdown => format!("```mermaid\n{source}```\n"),
        ReportFormat::Text | ReportFormat::Json => source.clone(),
    }
}

/// Write the diagram of each of `dialogs` to its own file in `dir`, which is
/// made when it is not there.
///
/// # Errors
///
/// What could not be made or written. A file that exists is never replaced:
/// the run stops at it, and the files written before it stay.
pub fn write_all(dialogs: &[&SipDialog], dir: &Path) -> Result<WrittenDiagrams, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("could not make the directory '{}': {e}", dir.display()))?;
    let mut taken = HashSet::new();
    let mut diagrams = Vec::with_capacity(dialogs.len());
    for dialog in dialogs {
        let file = file_name(&dialog.call_id, &mut taken);
        let path = dir.join(&file);
        crate::new_file::write_new(&path, diagram(dialog).mermaid.as_bytes())
            .map_err(|e| format!("could not write '{}': {e}", path.display()))?;
        diagrams.push(WrittenDiagram {
            call_id: dialog.call_id.clone(),
            file,
        });
    }
    Ok(WrittenDiagrams {
        schema_version: 1,
        directory: dir.display().to_string(),
        diagrams,
    })
}

/// The files as text: how many, where, and the call each one draws.
#[must_use]
pub fn render_written(answer: &WrittenDiagrams, format: ReportFormat) -> String {
    let rows: Vec<Vec<String>> = answer
        .diagrams
        .iter()
        .map(|d| vec![d.call_id.clone(), d.file.clone()])
        .collect();
    format!(
        "{} in {}\n\n{}",
        match rows.len() {
            1 => "1 diagram".to_string(),
            n => format!("{n} diagrams"),
        },
        super::clean(&answer.directory),
        super::table(format, &["Call-ID", "File"], &rows)
    )
}

/// The file name for `call_id`: the Call-ID with every character other than a
/// letter, a digit, `-`, `_` or `.` written as `_`, and `.mmd`.
///
/// Two Call-IDs can give one name, `a@b` and `a_b`, and `taken` holds the
/// names this run gave: the second call gets `a_b-2.mmd`, the next one 3.
fn file_name(call_id: &str, taken: &mut HashSet<String>) -> String {
    /// Leaves room for the number and the ending in the 255 bytes a file
    /// system gives a name.
    const LONGEST_STEM: usize = 200;
    let mut stem = crate::rtp::audio_export::call_file_stem(call_id, "call");
    // One byte per character: the stem is ASCII.
    stem.truncate(LONGEST_STEM);
    let mut name = format!("{stem}.mmd");
    let mut number = 1;
    while !taken.insert(name.clone()) {
        number += 1;
        name = format!("{stem}-{number}.mmd");
    }
    name
}

/// File names, and what a directory that holds files gets.
#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Call-IDs that give one name get different files, no Call-ID leaves the
    /// directory, and a long one fits a file name.
    #[test]
    fn every_call_gets_a_safe_name_of_its_own() {
        let mut taken = HashSet::new();
        let long = "x".repeat(400);
        let names: Vec<String> = ["a@b", "a_b", "../../etc/passwd", "..", "", &long, "a:b"]
            .iter()
            .map(|id| file_name(id, &mut taken))
            .collect();
        assert_eq!(names[0], "a_b.mmd", "{names:?}");
        assert_eq!(names[1], "a_b-2.mmd", "{names:?}");
        assert_eq!(names[2], "_.._etc_passwd.mmd", "{names:?}");
        assert_eq!(names[3], "call.mmd", "{names:?}");
        assert_eq!(names[4], "call-2.mmd", "{names:?}");
        assert!(names[5].len() < 255, "{names:?}");
        assert_eq!(names[6], "a_b-3.mmd", "{names:?}");
    }

    /// The files hold the diagrams, and a second run into the same directory
    /// replaces none of them.
    #[test]
    fn a_file_that_exists_is_not_replaced() -> Result<(), TestError> {
        let messages = crate::test_utils::sdp_call("drawn@example.com")?;
        let mut dialog = SipDialog::new(&messages[0]).ok_or("a dialog")?;
        dialog.messages.extend_from_slice(&messages[1..]);
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("made/for/it");
        let written = write_all(&[&dialog], &out)?;
        assert_eq!(
            written.diagrams[0].file, "drawn_example.com.mmd",
            "its name"
        );
        let path = out.join(&written.diagrams[0].file);
        let text = std::fs::read_to_string(&path)?;
        assert_eq!(text, diagram(&dialog).mermaid, "the diagram whole");

        std::fs::write(&path, "mine")?;
        let refusal = write_all(&[&dialog], &out).err().ok_or("a refusal")?;
        assert!(refusal.contains("drawn_example.com.mmd"), "{refusal}");
        assert_eq!(std::fs::read_to_string(&path)?, "mine", "left alone");
        Ok(())
    }
}
