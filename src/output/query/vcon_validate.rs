// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A vCon container checked against the schema of the version it names.
//!
//! One answer, [`VconValidation`], built by [`validate_bytes`]:
//! `POST /v1/vcon/validate` serializes it and `--vcon-validate` prints it.
//! The check is [`crate::output::vcon_schema::validate`], which the MCP
//! `validate_vcon` tool also runs, after the readers' one step
//! ([`crate::capture::vcon_input::open_bytes`]) opens a signed or encrypted
//! container to the unsigned vCon inside.

use crate::output::ReportFormat;

/// One place a vCon container disagrees with the schema of its version, or
/// with a rule of its draft that the schema cannot state.
#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct VconFinding {
    /// JSON Pointer to the offending value, `/dialog/2` shaped.
    pub instance_path: String,
    /// The schema keyword that refused it. For a rule the schema cannot
    /// state, the rule's id: the section of the draft and a word, such as
    /// `4.1.3-critical-subset`.
    #[cfg_attr(feature = "api", schema(example = "required"))]
    pub keyword: String,
    /// What was wrong, in one sentence.
    pub detail: String,
}

/// The verdict on a vCon container checked by the rules of the version it
/// names.
#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
pub struct VconValidation {
    /// Version of this response's shape.
    #[cfg_attr(feature = "api", schema(example = 3))]
    pub schema_version: u32,
    /// The one-word verdict: `valid` or `invalid`.
    pub verdict: String,
    /// The vCon syntax the container was judged by: `0.4.0` or `0.5.0`. It
    /// is the value of the container's `vcon` member when that is one of the
    /// two. A container that names no version is judged by the version its
    /// members are of, and one that names any other by `0.5.0`.
    #[cfg_attr(feature = "api", schema(example = "0.4.0"))]
    pub syntax: String,
    /// The Internet-Draft that defines that syntax.
    #[cfg_attr(feature = "api", schema(example = "draft-ietf-vcon-vcon-core-04"))]
    pub draft: String,
    /// The `$id` the vendored schema of that syntax declares. The schemas of
    /// `0.4.0` and `0.5.0` declare the same one.
    pub schema_id: String,
    /// Where that schema lives in the repository.
    #[cfg_attr(feature = "api", schema(example = "tests/schemas/vcon.schema.json"))]
    pub schema_path: String,
    /// Every finding. Empty on a clean pass.
    pub errors: Vec<VconFinding>,
    /// What a reader of the container should know and the verdict does not
    /// turn on: each `__REDACTED_REF_n` of a `0.5.0` container that
    /// `redacted_strings` has no entry for, which the draft reads as literal
    /// text. Empty for a `0.4.0` container.
    pub notes: Vec<VconFinding>,
}

/// Why a document could not be validated at all, as opposed to failing the
/// schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotValidated {
    /// The bytes are not JSON. REST answers 400.
    NotJson,
    /// The container could not be opened: a signature or an encryption the
    /// readers refuse. REST answers 422 with this message.
    Unopened(String),
    /// The JSON is not an object. REST answers 400.
    NotObject,
    /// A `critical` extension sipnab does not implement forbids reading it.
    /// REST answers 422.
    Critical(String),
}

impl std::fmt::Display for NotValidated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotJson => f.write_str("the body must be a JSON vCon container"),
            Self::Unopened(why) => f.write_str(why),
            Self::NotObject => f.write_str(
                "a vCon container is a JSON object; pass the container itself, not a \
                 string or array holding it",
            ),
            Self::Critical(why) => {
                write!(f, "sipnab must not validate this vCon container: {why}")
            }
        }
    }
}

/// The `schema_version` of a validate report, on every surface that gives one.
///
/// 3: the container is judged by the version it names, so the report gained
/// `syntax`, `draft` and `notes`, and `schema_path` depends on the container.
/// 2 dropped `deviations`, `explanations` and the
/// `valid-except-documented-deviation` verdict, which the core-04 schema left
/// nothing for.
pub const VALIDATION_SCHEMA_VERSION: u32 = 3;

/// Validate the container `bytes` hold, opened within `cap` bytes
/// ([`crate::capture::vcon_input::open_bytes`]). Needs the `vcon` feature,
/// which carries the vendored schema.
///
/// # Errors
///
/// [`NotValidated`] when the bytes cannot be validated: not JSON, a
/// container the readers will not open, JSON that is not an object, or a
/// `critical` extension sipnab does not implement.
///
/// What a reader without keys can judge is judged, as vcon-server 0.5.0
/// judges it
/// ([`crate::capture::vcon_input::open_bytes_reporting`]):
///
/// - An encrypted container sipnab holds no key for is judged by its members
///   and headers (core-05 section 6.3), as a `0.5.0` container, since the
///   version inside cannot be read; a note says the vCon inside was not
///   checked.
/// - A signature that names its certificate by `x5u` alone, when no fetch
///   is allowed (`--vcon-x5u-ca`), is not verified, and a note says so; the
///   vCon it signs is judged.
///
/// Beyond the rules of the version: a member name twice in one object of the
/// vCon is a finding (`3-duplicate-member`, the stricter reading of a
/// SHOULD).
#[cfg(feature = "vcon")]
pub fn validate_bytes(bytes: &[u8], cap: u64) -> Result<VconValidation, NotValidated> {
    use crate::capture::vcon_input::{ContainerError, Opened, open_bytes_reporting};
    let (container, unsigned, not_verified) = match open_bytes_reporting(bytes, cap) {
        Ok(Opened::Vcon {
            value,
            unsigned,
            not_verified,
        }) => (value, unsigned, not_verified),
        Ok(Opened::Sealed(layout)) => return Ok(sealed(layout)),
        Err(ContainerError::NotJson(_)) => return Err(NotValidated::NotJson),
        Err(e) => return Err(NotValidated::Unopened(e.to_string())),
    };
    if !container.is_object() {
        return Err(NotValidated::NotObject);
    }
    if let Some(why) = crate::capture::vcon_input::critical_refusal(&container) {
        return Err(NotValidated::Critical(why));
    }
    let report = crate::output::vcon_schema::validate(&container);
    let rows = |findings: Vec<crate::output::vcon_schema::SchemaFinding>| -> Vec<VconFinding> {
        findings
            .into_iter()
            .map(|f| VconFinding {
                instance_path: f.instance_path,
                keyword: f.keyword.to_string(),
                detail: f.detail,
            })
            .collect()
    };
    let mut errors = rows(report.errors);
    if let Some(path) = first_duplicate_member(&unsigned) {
        errors.push(VconFinding {
            instance_path: path,
            keyword: "3-duplicate-member".to_owned(),
            detail: "a member name the object has already: RFC 8259 section 4 says the names \
                     SHOULD be unique, and a reader cannot tell which value was meant"
                .to_owned(),
        });
    }
    let mut notes = rows(report.notes);
    notes.extend(not_verified.into_iter().map(|why| VconFinding {
        instance_path: String::new(),
        keyword: "6.2-not-verified".to_owned(),
        detail: why,
    }));
    let verdict = if errors.is_empty() {
        crate::output::vcon_schema::SchemaVerdict::Valid
    } else {
        crate::output::vcon_schema::SchemaVerdict::Invalid
    };
    Ok(VconValidation {
        schema_version: VALIDATION_SCHEMA_VERSION,
        verdict: verdict.as_str().to_string(),
        syntax: report.syntax.to_string(),
        draft: report.draft.to_string(),
        schema_id: report.schema_id,
        schema_path: report.schema_path.to_string(),
        errors,
        notes,
    })
}

/// The report on an encrypted container sipnab holds no key for: judged by
/// its members and headers, by core-05 section 6.3, the error of `layout`
/// its one finding.
#[cfg(feature = "vcon")]
fn sealed(layout: Result<(), String>) -> VconValidation {
    use crate::output::vcon_schema::{SchemaVerdict, Syntax};
    let syntax = Syntax::V0_5_0;
    let (verdict, errors) = match layout {
        Ok(()) => (SchemaVerdict::Valid, Vec::new()),
        Err(why) => (
            SchemaVerdict::Invalid,
            vec![VconFinding {
                instance_path: String::new(),
                keyword: "6.3-layout".to_owned(),
                detail: why,
            }],
        ),
    };
    VconValidation {
        schema_version: VALIDATION_SCHEMA_VERSION,
        verdict: verdict.as_str().to_string(),
        syntax: syntax.as_str().to_string(),
        draft: syntax.draft().to_string(),
        schema_id: syntax.schema()["$id"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        schema_path: syntax.schema_path().to_string(),
        errors,
        notes: vec![VconFinding {
            instance_path: String::new(),
            keyword: "6.3-not-decrypted".to_owned(),
            detail: format!(
                "the container is encrypted and no key was given (--vcon-key, or [vcon_input] \
                 key): its members and headers were judged by {} section 6.3, and the vCon \
                 inside was not read",
                syntax.draft()
            ),
        }],
    }
}

/// The media type of the gzip format
/// ([core-05 section 7.2](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-7.2)).
pub const GZIP_MEDIA_TYPE: &str = "application/vcon+gzip";

/// Why `bytes`, sent under the media type `media_type` (its parameters
/// left off), are not what it names: a body sent as
/// [`GZIP_MEDIA_TYPE`] that is not gzip. `None` when they are.
#[must_use]
pub fn media_type_mismatch(bytes: &[u8], media_type: &str) -> Option<String> {
    (media_type.trim().eq_ignore_ascii_case(GZIP_MEDIA_TYPE) && !bytes.starts_with(&[0x1f, 0x8b]))
        .then(|| {
            format!(
                "the body is sent as {GZIP_MEDIA_TYPE} and is not gzip: \
                 draft-ietf-vcon-vcon-core-05 section 7.2 makes that media type the gzip of a \
                 JSON vCon"
            )
        })
}

/// The JSON Pointer of the first member whose name its object already has,
/// in the JSON `bytes` hold; `None` when every object's names are unique or
/// the bytes are not JSON.
#[cfg(feature = "vcon")]
fn first_duplicate_member(bytes: &[u8]) -> Option<String> {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::cell::RefCell;

    /// The value at `path`, read for its member names.
    struct Walk<'f> {
        path: String,
        found: &'f RefCell<Option<String>>,
    }

    impl<'de> DeserializeSeed<'de> for Walk<'_> {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Walk<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            let mut index = 0usize;
            while seq
                .next_element_seed(Walk {
                    path: format!("{}/{index}", self.path),
                    found: self.found,
                })?
                .is_some()
            {
                index += 1;
            }
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(name) = map.next_key::<String>()? {
                let path = format!(
                    "{}/{}",
                    self.path,
                    name.replace('~', "~0").replace('/', "~1")
                );
                if !seen.insert(name) && self.found.borrow().is_none() {
                    *self.found.borrow_mut() = Some(path.clone());
                }
                map.next_value_seed(Walk {
                    path,
                    found: self.found,
                })?;
            }
            Ok(())
        }
    }

    let found = RefCell::new(None);
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    Walk {
        path: String::new(),
        found: &found,
    }
    .deserialize(&mut reader)
    .ok()?;
    found.into_inner()
}

/// The verdict as text: a line naming the document, the verdict, the syntax
/// and its draft; then on an invalid document one row per finding; then one
/// row per note, when there is any.
#[must_use]
pub fn render(document: &str, answer: &VconValidation, format: ReportFormat) -> String {
    let document = super::clean(document);
    let judged_by = format!("as vCon {} ({})", answer.syntax, answer.draft);
    let rows = |findings: &[VconFinding]| -> Vec<Vec<String>> {
        findings
            .iter()
            .map(|f| vec![f.instance_path.clone(), f.keyword.clone(), f.detail.clone()])
            .collect()
    };
    let mut out = if answer.errors.is_empty() {
        format!("{document}: {} {judged_by}\n", answer.verdict)
    } else {
        format!(
            "{document}: {}: {} {judged_by}\n",
            answer.verdict,
            super::plural(answer.errors.len() as u64, "finding"),
        )
    };
    if !answer.errors.is_empty() {
        out.push_str(&super::table(
            format,
            &["Path", "Keyword", "Detail"],
            &rows(&answer.errors),
        ));
    }
    if !answer.notes.is_empty() {
        out.push_str("Notes, which the verdict does not turn on:\n");
        out.push_str(&super::table(
            format,
            &["Path", "Rule", "Detail"],
            &rows(&answer.notes),
        ));
    }
    out
}

#[cfg(all(test, feature = "vcon"))]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    type TestError = Box<dyn std::error::Error>;

    /// The directory of vcon-server's conformance vectors for core-05.
    fn vectors() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/vcon-conformance/core-05")
    }

    use crate::capture::vcon_input::MAX_CONTAINER_BYTES;

    /// A JSON file of the vector directory.
    fn read_json(name: &str) -> Result<serde_json::Value, TestError> {
        let path = vectors().join(name);
        Ok(serde_json::from_slice(
            &std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?,
        )?)
    }

    /// `id` to `why` for one list of `sipnab.json`.
    fn stated(
        statement: &serde_json::Value,
        list: &str,
    ) -> Result<BTreeMap<String, String>, TestError> {
        let mut out = BTreeMap::new();
        for entry in statement[list]
            .as_array()
            .ok_or_else(|| format!("{list} is a list"))?
        {
            let id = entry["id"].as_str().ok_or("an entry has an id")?;
            let why = entry["why"].as_str().unwrap_or_default();
            assert!(!why.is_empty(), "{list}: {id} says why");
            assert!(
                out.insert(id.to_owned(), why.to_owned()).is_none(),
                "{list}: {id} is listed twice"
            );
        }
        Ok(out)
    }

    /// Every conformance vector of vcon-server gets from the validate report
    /// the answer its manifest expects, or the one `sipnab.json` records
    /// with its reason. The report opens a signed vector as every reader
    /// does, so the JOSE layouts of core-05 sections 6.2.1 and 6.2.2 are
    /// judged on the way, and an encrypted one as a reader without keys.
    /// Each is sent as the manifest says: gzipped when it says `gzip`, under
    /// its `media_type`, to a reader set to support its `supported_critical`.
    ///
    /// vcon-server is the store a sipnab forwarder posts to, and these are
    /// the files it holds itself to. A vector whose answer here is not the
    /// manifest's is a container one of the two accepts and the other
    /// refuses, so each such vector is named, and a name that stops being
    /// true fails.
    #[test]
    fn the_report_answers_vcon_servers_core_05_vectors() -> Result<(), TestError> {
        let manifest = read_json("manifest.json")?;
        let statement = read_json("sipnab.json")?;
        let not_copied = stated(&statement, "not_copied")?;
        let differs = stated(&statement, "differs")?;
        let all = manifest["vectors"].as_array().ok_or("vectors")?;
        assert_eq!(
            manifest["draft"], "draft-ietf-vcon-vcon-core-05",
            "the manifest is the core-05 one"
        );

        let supported = manifest["supported_critical"]
            .as_array()
            .ok_or("supported_critical")?
            .iter()
            .filter_map(|name| name.as_str().map(str::to_owned))
            .collect();
        crate::capture::vcon_input::set_supported_critical(supported);

        let (mut accepted, mut refused) = (0, 0);
        let mut seen = std::collections::BTreeSet::new();
        let mut wrong = Vec::new();
        for vector in all {
            let id = vector["id"].as_str().ok_or("id")?;
            let file = vectors().join(vector["file"].as_str().ok_or("file")?);
            seen.insert(id);
            if not_copied.contains_key(id) {
                assert!(!file.exists(), "{id} is listed as not copied and is here");
                continue;
            }
            let mut bytes = std::fs::read(&file).map_err(|e| format!("{id}: {e}"))?;
            if vector["gzip"].as_bool() == Some(true) {
                use std::io::Write as _;
                let mut gzip =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                gzip.write_all(&bytes)?;
                bytes = gzip.finish()?;
            }
            let answer = match vector["media_type"]
                .as_str()
                .and_then(|sent| media_type_mismatch(&bytes, sent))
            {
                Some(why) => Err(NotValidated::Unopened(why)),
                None => validate_bytes(&bytes, MAX_CONTAINER_BYTES),
            };
            let accepts = answer.as_ref().is_ok_and(|a| a.verdict == "valid");
            let expected = match vector["expect"].as_str() {
                Some("accept") => true,
                Some("refuse") => false,
                other => return Err(format!("{id}: expect is {other:?}").into()),
            };
            if (accepts != expected) != differs.contains_key(id) {
                wrong.push(format!(
                    "{id} ({}): the manifest expects {}, sipnab.json {} it, and sipnab answers \
                     {answer:?}",
                    vector["rule"].as_str().unwrap_or("no rule id"),
                    vector["expect"],
                    if differs.contains_key(id) {
                        "lists"
                    } else {
                        "does not list"
                    },
                ));
            }
            if accepts {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert!(
            wrong.is_empty(),
            "tests/fixtures/vcon-conformance/core-05/sipnab.json lists the vectors where \
             sipnab's answer is not the manifest's, and these disagree with it:\n{}",
            wrong.join("\n")
        );
        for id in not_copied.keys().chain(differs.keys()) {
            assert!(
                seen.contains(id.as_str()),
                "sipnab.json names {id}, which is no vector"
            );
        }
        assert!(
            accepted >= 40 && refused >= 40,
            "both answers must occur often: {accepted} accepted, {refused} refused"
        );
        Ok(())
    }

    /// The text names the syntax and the draft, lists the findings, and sets
    /// the notes apart as what the verdict does not turn on.
    #[test]
    fn the_text_names_the_syntax_and_sets_notes_apart() -> Result<(), TestError> {
        let container = serde_json::json!({
            "vcon": "0.5.0",
            "uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde",
            "created_at": "2026-09-01T12:00:00Z",
            "subject": "typed __REDACTED_REF_4 by hand",
            "parties": []
        });
        let answer = validate_bytes(container.to_string().as_bytes(), MAX_CONTAINER_BYTES)
            .map_err(|e| e.to_string())?;
        assert_eq!(answer.schema_version, 3, "the shape that names the syntax");
        let text = render("a.vcon.json", &answer, ReportFormat::Text);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[..2],
            [
                "a.vcon.json: valid as vCon 0.5.0 (draft-ietf-vcon-vcon-core-05)",
                "Notes, which the verdict does not turn on:",
            ],
            "{text}"
        );
        assert_eq!(
            lines.last().copied(),
            Some(
                "/subject  4.1.16-validate  `__REDACTED_REF_4` has no entry in \
                 `redacted_strings`: it is literal text, not a redaction"
            ),
            "{text}"
        );

        let invalid = serde_json::json!({"vcon": "0.4.0", "created_at": "2026-09-01T12:00:00Z"});
        let answer = validate_bytes(invalid.to_string().as_bytes(), MAX_CONTAINER_BYTES)
            .map_err(|e| e.to_string())?;
        let text = render("b.vcon.json", &answer, ReportFormat::Text);
        assert_eq!(
            text.lines().next(),
            Some("b.vcon.json: invalid: 1 finding as vCon 0.4.0 (draft-ietf-vcon-vcon-core-04)"),
            "{text}"
        );
        assert!(
            !text.contains("Notes"),
            "a 0.4.0 container has no notes: {text}"
        );
        Ok(())
    }
}
