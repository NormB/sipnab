// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What is wrong with a JSON text, without the text.

use serde_json::error::Category;

/// What `error` says, with the line and the column when they are known, and
/// with nothing of the text: the kind of the fault, and the name of a member
/// that is missing. A message about the syntax has that form already, and is
/// passed on.
pub(crate) fn problem(error: &serde_json::Error) -> String {
    let said = error.to_string();
    if error.classify() != Category::Data {
        return said;
    }
    // A missing member is one that sipnab names, not the text.
    let missing = said
        .strip_prefix("missing field `")
        .and_then(|rest| rest.split_once('`'));
    let what = match missing {
        Some((name, _)) => format!("the member `{name}` is missing"),
        None if said.starts_with("unknown field") => "a member is not known here".to_string(),
        None if said.starts_with("duplicate field") => "a member is there twice".to_string(),
        None => "a value has the wrong type or form".to_string(),
    };
    match (error.line(), error.column()) {
        (0, _) => what,
        (line, column) => format!("{what} at line {line} column {column}"),
    }
}

#[cfg(test)]
mod tests {
    use super::problem;

    #[derive(serde::Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[expect(dead_code, reason = "only its errors are read")]
    struct Record {
        id: u8,
        name: Option<String>,
    }

    /// Each kind of error names what is wrong and its place, and no value and
    /// no member of the text.
    #[test]
    fn an_error_names_the_place_and_not_the_text() -> Result<(), Box<dyn std::error::Error>> {
        for (text, says) in [
            ("{\"id\": \"wrongword\"}", "wrong type or form at line 1"),
            ("{\"id\": 1, \"wrongword\": 2}", "not known here at line 1"),
            ("{\"id\": 1, \"id\": 2}", "there twice at line 1"),
            ("{\"name\": \"wrongword\"}", "`id` is missing at line 1"),
            ("{\"name\": \"wrongword\", }", "at line 1 column"),
        ] {
            let e = serde_json::from_str::<Record>(text)
                .err()
                .ok_or("it was read")?;
            let said = problem(&e);
            assert!(said.contains(says), "{says}: {said}");
            assert!(!said.contains("wrongword"), "{said}");
        }
        let value = serde_json::json!({"id": "wrongword"});
        let e = serde_json::from_value::<Record>(value)
            .err()
            .ok_or("it was read")?;
        assert_eq!(
            problem(&e),
            "a value has the wrong type or form",
            "a value read before has no line to name"
        );
        Ok(())
    }
}
