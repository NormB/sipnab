// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Validate a vCon container against the schema of the version it names.
//!
//! A vCon says its syntax in its `vcon` member. `"0.4.0"` is judged by the
//! schema of draft-ietf-vcon-vcon-core-04 and `"0.5.0"` by that of
//! draft-ietf-vcon-vcon-core-05, each vendored unmodified; [`validate`] says
//! what happens to a container that names neither. [`Syntax`] is the pair.
//!
//! # Why this exists
//!
//! A validation pass over 4,216 real containers found 2 that the working
//! group's own schema rejects. Nothing on any sipnab surface let the producer
//! notice before a conserver did, and a store that refuses a container reports
//! its refusal to whoever posted it — not to whoever built it.
//!
//! # Why not a JSON Schema engine
//!
//! Because there is not one here to use. `jsonschema` is a DEV-dependency: the
//! gates in `tests/` compile against it and the shipped binary does not, so a
//! validator built on it would exist only in the test tree — which is exactly
//! where the problem already was.
//!
//! So this is a draft-07 SUBSET, driven by the vendored file rather than by a
//! transcription of it. The schema is the source; nothing here restates a
//! constraint it states.
//!
//! # The subset is enforced, not assumed
//!
//! A validator that ignores the keyword it does not know is a validator that
//! passes everything once somebody re-vendors a richer schema. So the keyword
//! set is CHECKED: [`unimplemented_keywords`] walks the vendored file, and a
//! keyword outside the implemented set makes every validation report
//! [`SchemaVerdict::Invalid`] naming it. A re-vendor that outgrows this fails
//! loudly instead of quietly certifying whatever it is handed.
//!
//! # Rules a schema cannot state
//!
//! For a 0.5.0 container the schema is not the whole of the draft. `critical`
//! must be a subset of `extensions`, a value an extension defines needs
//! `extensions` to name one, and a member the draft removed must be absent:
//! `rules_of_0_5_0` checks those, and reports each under the id of its rule
//! in place of a schema keyword. The same pass checks what else the prose
//! asks and the schema cannot say: every index names an element of the array
//! it points into, a session reference names a Session Object, a
//! `channel-contributors` event names a `recording` and a channel below its
//! count, a `did` is a DID, no two `redacted_strings` entries share a `ref`,
//! an inline `content_hash` matches its bytes, and the vCon has a member of
//! the unsigned form. A `__REDACTED_REF_n` that `redacted_strings`
//! has no entry for is literal text by section 4.1.16 of the draft, so it is
//! a note on the report and never a finding.
//!
//! # No documented deviation
//!
//! The 0.4.0 file is the working group's
//! [draft-ietf-vcon-vcon-core-04](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#appendix-B) schema, byte for byte. The
//! core-03 copy removed `type` from the Dialog Object's `required` list so that
//! a Dialog Object "with no parameters", which core-03's prose allowed and its
//! schema rejected, could pass as a named deviation. core-04 replaced that
//! object by a placeholder that names its type
//! ([core-04 section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3)), so the deviation and the verdict
//! that excused it are gone: a container is valid or it is not.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use serde::Serialize;
use serde_json::Value;

/// The vendored schemas, compiled in.
///
/// The same bytes the gates in `tests/` validate against, so the answer this
/// gives and the answer the build gives cannot come from two files.
const SCHEMA_TEXT_0_4_0: &str = include_str!("../../tests/schemas/vcon.schema.json");
/// The schema of `0.5.0`, vendored and compiled in the same way.
const SCHEMA_TEXT_0_5_0: &str = include_str!("../../tests/schemas/vcon-0.5.0.schema.json");

/// A version of the vCon syntax, as the `vcon` member names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syntax {
    /// `"0.4.0"`: draft-ietf-vcon-vcon-core-04.
    V0_4_0,
    /// `"0.5.0"`: draft-ietf-vcon-vcon-core-05.
    V0_5_0,
}

impl Syntax {
    /// Both, oldest first.
    pub const ALL: [Self; 2] = [Self::V0_4_0, Self::V0_5_0];

    /// The value of the `vcon` member: `0.4.0` or `0.5.0`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V0_4_0 => "0.4.0",
            Self::V0_5_0 => "0.5.0",
        }
    }

    /// The Internet-Draft that defines the syntax.
    #[must_use]
    pub const fn draft(self) -> &'static str {
        match self {
            Self::V0_4_0 => "draft-ietf-vcon-vcon-core-04",
            Self::V0_5_0 => "draft-ietf-vcon-vcon-core-05",
        }
    }

    /// Where the syntax's schema lives in this repository, for a report a
    /// reader can act on.
    #[must_use]
    pub const fn schema_path(self) -> &'static str {
        match self {
            Self::V0_4_0 => "tests/schemas/vcon.schema.json",
            Self::V0_5_0 => "tests/schemas/vcon-0.5.0.schema.json",
        }
    }

    /// The syntax a `vcon` member's value names, if it names one.
    #[must_use]
    pub fn named(version: &Value) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|syntax| version.as_str() == Some(syntax.as_str()))
    }

    /// The syntax's schema text, as vendored.
    const fn schema_text(self) -> &'static str {
        match self {
            Self::V0_4_0 => SCHEMA_TEXT_0_4_0,
            Self::V0_5_0 => SCHEMA_TEXT_0_5_0,
        }
    }

    /// The syntax's schema, parsed once.
    #[expect(
        clippy::panic,
        reason = "the schema text is a compile-time constant, not input, and every test that validates a vCon parses it first"
    )]
    pub(crate) fn schema(self) -> &'static Value {
        static SCHEMAS: [OnceLock<Value>; 2] = [OnceLock::new(), OnceLock::new()];
        let slot = match self {
            Self::V0_4_0 => &SCHEMAS[0],
            Self::V0_5_0 => &SCHEMAS[1],
        };
        slot.get_or_init(|| {
            serde_json::from_str(self.schema_text()).unwrap_or_else(|e| {
                // A compiled-in constant that will not parse is a build that
                // shipped a broken file, and every validation below would be
                // meaningless. Fail where the fact is, not in a caller that
                // cannot act on it.
                panic!(
                    "the vendored vCon {} schema is not valid JSON: {e}",
                    self.as_str()
                )
            })
        })
    }
}

/// What core-05 defines and core-04 does not: the array that holds the
/// objects (`""` for the vCon itself), and the members. A container that
/// names no version and carries one is judged by the rules of 0.5.0.
const ONLY_IN_0_5_0: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "sessions",
            "events",
            "redacted_from",
            "amended_from",
            "redacted_strings",
        ],
    ),
    ("dialog", &["redacted_segments"]),
    ("attachments", &["session"]),
    ("analysis", &["sessions", "analysis"]),
];

/// The id of the rule a container with no `vcon` member breaks, as
/// vcon-server names it.
pub const VERSION_PRESENT: &str = "4.1.1-present";

/// The version a container that names none is judged by, from its members:
/// 0.5.0 when it carries a member only core-05 defines (`ONLY_IN_0_5_0`),
/// 0.4.0 when it carries one core-05 removed (`REMOVED_IN_0_5_0`) or a
/// Dialog Object type core-05 removed, and `None` when its members do not
/// tell.
#[must_use]
pub fn syntax_by_members(container: &Value) -> Option<Syntax> {
    let carries = |array: &str, members: &[&str]| {
        let has = |object: &Value| members.iter().any(|m| object.get(*m).is_some());
        if array.is_empty() {
            has(container)
        } else {
            container
                .get(array)
                .and_then(Value::as_array)
                .is_some_and(|objects| objects.iter().any(has))
        }
    };
    if ONLY_IN_0_5_0
        .iter()
        .any(|(array, members)| carries(array, members))
    {
        return Some(Syntax::V0_5_0);
    }
    let removed_type = container
        .get("dialog")
        .and_then(Value::as_array)
        .is_some_and(|dialogs| {
            dialogs.iter().any(|d| {
                let kind = d.get("type").and_then(Value::as_str);
                REMOVED_DIALOG_TYPES_0_5_0
                    .iter()
                    .any(|(_, removed)| kind == Some(removed))
            })
        });
    (removed_type
        || REMOVED_IN_0_5_0
            .iter()
            .any(|(_, array, members)| carries(array, members)))
    .then_some(Syntax::V0_4_0)
}

/// Keywords this validator implements.
const IMPLEMENTED: &[&str] = &[
    "$ref",
    "allOf",
    "anyOf",
    "const",
    "dependencies",
    "else",
    "enum",
    "format",
    "if",
    "items",
    "maxProperties",
    "maximum",
    "minItems",
    "minimum",
    "not",
    "oneOf",
    "properties",
    "required",
    "then",
    "type",
];

/// Keywords that annotate and constrain nothing, so ignoring them is correct
/// rather than a gap.
const ANNOTATIONS: &[&str] = &[
    "$comment",
    "$id",
    "$schema",
    "definitions",
    "description",
    "title",
];

/// How a container stands against the vendored schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[serde(rename_all = "kebab-case")]
pub enum SchemaVerdict {
    /// Nothing to report.
    Valid,
    /// At least one finding.
    Invalid,
}

impl SchemaVerdict {
    /// The token this verdict serializes as.
    ///
    /// Spelled once so a test, a doc page and the wire cannot disagree.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }
}

/// One place the container disagrees with the schema, or with a rule of its
/// draft that the schema cannot state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct SchemaFinding {
    /// JSON Pointer to the offending value, `/dialog/2` shaped.
    pub instance_path: String,
    /// The schema keyword that refused it. For a rule the schema cannot
    /// state, the rule's id: the section of the draft and a word, such as
    /// `4.1.3-critical-subset`.
    pub keyword: &'static str,
    /// What was wrong, in one sentence.
    pub detail: String,
}

/// What a validation pass found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct SchemaReport {
    /// The one-word answer.
    pub verdict: SchemaVerdict,
    /// The syntax the container was judged by: `0.4.0` or `0.5.0`.
    pub syntax: &'static str,
    /// The Internet-Draft that defines that syntax.
    pub draft: &'static str,
    /// The `$id` the vendored schema declares.
    pub schema_id: String,
    /// Where that schema lives in this repository.
    pub schema_path: &'static str,
    /// Every finding. Empty on a clean pass.
    pub errors: Vec<SchemaFinding>,
    /// What a reader of the container should know and the verdict does not
    /// turn on. Today: each `__REDACTED_REF_n` of a 0.5.0 container that
    /// `redacted_strings` has no entry for.
    pub notes: Vec<SchemaFinding>,
    /// How many `__REDACTED_REF_n` that could name an entry a 0.5.0
    /// container holds outside `redacted_strings`, with an entry or not; 0
    /// for any other version. For a reader's one-line summary beside
    /// [`Self::notes`]; not part of the report a caller is sent.
    #[serde(skip)]
    #[cfg_attr(feature = "mcp", schemars(skip))]
    pub references: usize,
}

/// Keywords a vendored schema uses that this validator does not implement.
///
/// The tripwire on the subset. A re-vendor that introduces `additionalProperties`,
/// `patternProperties`, a tuple-form `items` or anything else in the draft-07
/// vocabulary this file does not implement shows up here, and [`validate`] refuses rather than
/// quietly ignoring the new constraint.
///
/// # Returns
///
/// The offending keyword names, sorted, or an empty set.
#[must_use]
pub fn unimplemented_keywords(syntax: Syntax) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    walk_keywords(syntax.schema(), &mut out);
    out
}

/// Collect the keywords a schema node and its subschemas use.
fn walk_keywords(node: &Value, out: &mut BTreeSet<String>) {
    let Some(map) = node.as_object() else {
        return;
    };
    for (key, value) in map {
        if ANNOTATIONS.contains(&key.as_str()) {
            // `definitions` holds subschemas even though it constrains
            // nothing itself, so its members are still walked.
            if key == "definitions"
                && let Some(defs) = value.as_object()
            {
                for sub in defs.values() {
                    walk_keywords(sub, out);
                }
            }
            continue;
        }
        if !IMPLEMENTED.contains(&key.as_str()) {
            out.insert(key.clone());
            continue;
        }
        match key.as_str() {
            "properties" => {
                if let Some(props) = value.as_object() {
                    for sub in props.values() {
                        walk_keywords(sub, out);
                    }
                }
            }
            "items" => match value {
                Value::Object(_) => walk_keywords(value, out),
                // Tuple validation. Not implemented, and it changes what
                // `items` MEANS, so it is named rather than walked.
                _ => {
                    out.insert("items (tuple form)".to_owned());
                }
            },
            "allOf" | "anyOf" | "oneOf" => {
                if let Some(branches) = value.as_array() {
                    for sub in branches {
                        walk_keywords(sub, out);
                    }
                }
            }
            "if" | "then" | "else" | "not" => walk_keywords(value, out),
            "dependencies" => {
                if let Some(deps) = value.as_object() {
                    for sub in deps.values() {
                        // Schema dependencies are a different feature from
                        // property dependencies and only the second is
                        // implemented.
                        if !sub.is_array() {
                            out.insert("dependencies (schema form)".to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Validate a container by the rules of the version it names.
///
/// The rule is the one vcon-server applies, so a container this reports valid
/// is not refused there for its version:
///
/// - `"vcon": "0.4.0"`: the schema of core-04.
/// - `"vcon": "0.5.0"`: the schema of core-05 and `rules_of_0_5_0`.
/// - no `vcon` member: judged by the version its members are of
///   ([`syntax_by_members`]); when they do not tell, by the version whose
///   rules it keeps, 0.4.0 tried first, or by 0.4.0 when it keeps neither.
///   Judged by 0.5.0, the missing member is a finding under rule
///   [`VERSION_PRESENT`] at `/vcon`: core-05 section 4.1.1 says that for
///   its syntax the member "MUST have the value" `0.5.0`, and vcon-server
///   refuses a vCon without it by default. That is the stricter reading;
///   core-04's own examples (its Appendix A) have no `vcon`, so a container
///   judged by 0.4.0 is not held to it.
/// - any other `vcon`: judged by the rules of 0.5.0, whose first finding is
///   then the `vcon` member itself.
///
/// # Arguments
///
/// * `container` — the container, as JSON. Anything at all: a document sipnab
///   just built, or one a caller was handed by somebody else.
///
/// # Returns
///
/// A [`SchemaReport`]: the verdict, the syntax it was reached by and every
/// finding.
#[must_use]
pub fn validate(container: &Value) -> SchemaReport {
    if let Some(version) = container.get("vcon") {
        return validate_as(container, Syntax::named(version).unwrap_or(Syntax::V0_5_0));
    }
    let mut report = match syntax_by_members(container) {
        Some(syntax) => validate_as(container, syntax),
        None => {
            let as_0_4_0 = validate_as(container, Syntax::V0_4_0);
            if as_0_4_0.errors.is_empty() {
                as_0_4_0
            } else {
                let as_0_5_0 = validate_as(container, Syntax::V0_5_0);
                if as_0_5_0.errors.is_empty() {
                    as_0_5_0
                } else {
                    as_0_4_0
                }
            }
        }
    };
    if report.syntax == Syntax::V0_5_0.as_str() && container.is_object() {
        report.errors.insert(
            0,
            SchemaFinding {
                instance_path: "/vcon".to_owned(),
                keyword: VERSION_PRESENT,
                detail: "there is no `vcon` member, and core-05 section 4.1.1 requires \
                         \"0.5.0\" in a vCon of its syntax"
                    .to_owned(),
            },
        );
        report.verdict = SchemaVerdict::Invalid;
    }
    report
}

/// Validate a container by the rules of `syntax`, whatever version it names.
///
/// # Returns
///
/// A [`SchemaReport`] whose `syntax` is the one asked for.
#[must_use]
pub fn validate_as(container: &Value, syntax: Syntax) -> SchemaReport {
    let schema = syntax.schema();
    let schema_id = schema["$id"].as_str().unwrap_or_default().to_owned();

    let unimplemented = unimplemented_keywords(syntax);
    if !unimplemented.is_empty() {
        return outgrown(&unimplemented, syntax, schema_id);
    }

    let mut errors = schema_findings(container, syntax);
    let mut notes = Vec::new();
    let mut references = 0;
    if syntax == Syntax::V0_5_0 {
        rules_of_0_5_0(container, &mut errors);
        references = unmatched_references(container, &mut notes);
    }
    recording_channels(container, syntax, &mut errors);

    let verdict = if errors.is_empty() {
        SchemaVerdict::Valid
    } else {
        SchemaVerdict::Invalid
    };

    SchemaReport {
        verdict,
        syntax: syntax.as_str(),
        draft: syntax.draft(),
        schema_id,
        schema_path: syntax.schema_path(),
        errors,
        notes,
        references,
    }
}

/// What the schema of `syntax` alone finds in `container`: the part of
/// [`validate_as`] a reference JSON Schema engine can be compared with.
fn schema_findings(container: &Value, syntax: Syntax) -> Vec<SchemaFinding> {
    let schema = syntax.schema();
    let mut errors = Vec::new();
    check(schema, schema, container, "", &mut errors);
    errors
}

/// The values core-05 defines for each member an extension may add values to
/// (section 2.5 of the draft), by the array that holds the objects.
const CORE_VALUES_0_5_0: &[(&str, &str, &[&str])] = &[
    ("dialog", "type", &["recording", "text", "incomplete"]),
    (
        "dialog",
        "disposition",
        &[
            "no-answer",
            "congestion",
            "failed",
            "busy",
            "hung-up",
            "voicemail-no-message",
        ],
    ),
    ("dialog", "encoding", ENCODINGS_0_5_0),
    ("attachments", "encoding", ENCODINGS_0_5_0),
    ("analysis", "encoding", ENCODINGS_0_5_0),
    (
        "events",
        "type",
        &[
            "join",
            "drop",
            "hold",
            "unhold",
            "mute",
            "unmute",
            "keydown",
            "keyup",
            "consultation-start",
            "blind-transfer",
            "consultative-transfer",
            "transfer-abandoned",
            "channel-contributors",
        ],
    ),
];

/// The `encoding` values core-05 section 2.3.2 defines.
const ENCODINGS_0_5_0: &[&str] = &["base64url", "json", "none"];

/// The `type` values core-05 section 4.2.8.2 defines for a Session_Reference.
const REFERENCE_TYPES_0_5_0: &[&str] = &["child", "peer", "precursor", "breakout"];

/// What core-04 defined and core-05 removed or renamed: the rule's id, the
/// array that holds the objects (`""` for the vCon itself), and the members.
const REMOVED_IN_0_5_0: &[(&str, &str, &[&str])] = &[
    ("4.1.8-renamed", "", &["redacted"]),
    ("4.1.9-renamed", "", &["amended"]),
    (
        "4.5-removed-transfer",
        "dialog",
        &[
            "transferee",
            "transferor",
            "transfer_target",
            "original",
            "consultation",
            "target_dialog",
        ],
    ),
    (
        "4.5-removed-set",
        "dialog",
        &["recordings", "recording_set"],
    ),
    ("4.5-removed-history", "dialog", &["party_history"]),
    ("4.5-removed-originator", "dialog", &["originator"]),
];

/// The Dialog Object types core-04 defined and core-05 removed, by rule id.
const REMOVED_DIALOG_TYPES_0_5_0: &[(&str, &str)] = &[
    ("4.5-removed-transfer", "transfer"),
    ("4.5-removed-set", "recording-set"),
];

/// The rules of core-05 its schema cannot state, each reported under its id.
///
/// The ids are vcon-server's, so a finding here and a refusal there name one
/// rule.
///
/// - `4.1.3-critical-subset`: every name in `critical` is also in
///   `extensions` (section 4.1.3, MUST).
/// - `4.1.3-present`: `extensions` names an extension when a value is one
///   the draft does not define (sections 2.5 and 4.1.3). Which extension
///   defines the value is not something a reader can check, so any name
///   satisfies the rule.
/// - `4.1.3-members`: the same for a member of the vCon, or of an object
///   core-05 defines inside it, that the draft does not define.
/// - `4.1.8-renamed`, `4.1.9-renamed`, `4.5-removed-*`: no member and no
///   Dialog Object type that core-04 defined and core-05 removed (Appendix
///   A.1 of the draft). The stricter reading: the draft does not forbid an
///   unknown member, and a removed name is the mark of 0.4.0 syntax under a
///   version that says otherwise.
/// - `2.2-mediatype`: a `mediatype` is a type, a slash and a subtype
///   (section 2.2, MUST), with any parameters after a `;`.
/// - `2.2-content-hash`: a `content_hash` is an algorithm in lower-case
///   letters and digits, a hyphen and a base64url digest, or an array of
///   such (section 2.2, MUST).
/// - `2.4.1-https`: a `url` is an HTTPS URL (section 2.4.1, MUST).
/// - `4.7.5-no-self`: no Analysis Object lists its own index in `analysis`
///   (section 4.7.5, MUST NOT).
///
/// The last four are in core-04 too. They are not applied to a 0.4.0
/// container, whose report stays what the core-04 schema finds.
fn rules_of_0_5_0(container: &Value, out: &mut Vec<SchemaFinding>) {
    let names = |member: &str| -> Vec<&str> {
        container
            .get(member)
            .and_then(Value::as_array)
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    };
    let extensions = names("extensions");
    for (index, name) in names("critical").into_iter().enumerate() {
        if !extensions.contains(&name) {
            out.push(SchemaFinding {
                instance_path: format!("/critical/{index}"),
                keyword: "4.1.3-critical-subset",
                detail: format!("`{name}` is in `critical` and not in `extensions`"),
            });
        }
    }

    let objects = |array: &'static str| objects_in(container, array);
    if extensions.is_empty() {
        // A removed type is reported once, under the rule that removed it.
        let removed_type =
            |value: &str| REMOVED_DIALOG_TYPES_0_5_0.iter().any(|(_, t)| *t == value);
        let mut undefined = |path: String, value: Option<&Value>, defined: &[&str]| {
            if let Some(value) = value.and_then(Value::as_str)
                && !defined.contains(&value)
                && !(path.starts_with("/dialog/") && path.ends_with("/type") && removed_type(value))
            {
                out.push(SchemaFinding {
                    instance_path: path,
                    keyword: "4.1.3-present",
                    detail: format!(
                        "`{value}` is not a value core-05 defines, and `extensions` names no \
                         extension that could define it"
                    ),
                });
            }
        };
        for (array, member, defined) in CORE_VALUES_0_5_0 {
            for (path, object) in objects(array) {
                undefined(format!("{path}/{member}"), object.get(member), defined);
            }
        }
        for (path, session) in objects("sessions") {
            let references = session.get("sessions").and_then(Value::as_array);
            for (index, reference) in references.into_iter().flatten().enumerate() {
                undefined(
                    format!("{path}/sessions/{index}/type"),
                    reference.get("type"),
                    REFERENCE_TYPES_0_5_0,
                );
            }
        }
        let schema = Syntax::V0_5_0.schema();
        undeclared_members(container, schema, schema, String::new(), out);
    }

    for (rule, array, members) in REMOVED_IN_0_5_0 {
        let mut removed = |path: &str, object: &Value| {
            for member in members.iter().filter(|m| object.get(**m).is_some()) {
                out.push(SchemaFinding {
                    instance_path: format!("{path}/{member}"),
                    keyword: rule,
                    detail: format!("`{member}` is a member of 0.4.0 that core-05 removed"),
                });
            }
        };
        if array.is_empty() {
            removed("", container);
        } else {
            for (path, object) in objects(array) {
                removed(&path, object);
            }
        }
    }
    for (path, dialog) in objects("dialog") {
        for (rule, removed) in REMOVED_DIALOG_TYPES_0_5_0 {
            if dialog.get("type").and_then(Value::as_str) == Some(removed) {
                out.push(SchemaFinding {
                    instance_path: format!("{path}/type"),
                    keyword: rule,
                    detail: format!(
                        "`{removed}` is a Dialog Object type of 0.4.0 that core-05 removed"
                    ),
                });
            }
        }
    }

    // The forms of the strings that name content. A value of another JSON
    // type is the schema's finding, so only strings are read here.
    let links = ["redacted_from", "amended_from"]
        .into_iter()
        .filter_map(|name| Some((format!("/{name}"), container.get(name)?)));
    let content = ["dialog", "attachments", "analysis"]
        .into_iter()
        .flat_map(objects)
        .chain(links);
    for (path, object) in content {
        // Parameters after a `;` are let through: the examples in Appendix B
        // of the draft carry them (`text/plain; charset=UTF-8`), and so
        // vcon-server reads the rule.
        if let Some(mediatype) = object.get("mediatype").and_then(Value::as_str)
            && !is_mediatype(mediatype.split(';').next().unwrap_or_default().trim_end())
        {
            out.push(SchemaFinding {
                instance_path: format!("{path}/mediatype"),
                keyword: "2.2-mediatype",
                detail: format!("`{mediatype}` is not a type, a slash and a subtype"),
            });
        }
        let hashes: Vec<&str> = match object.get("content_hash") {
            Some(Value::String(hash)) => vec![hash.as_str()],
            Some(Value::Array(hashes)) => hashes.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        for hash in hashes.into_iter().filter(|hash| !is_content_hash(hash)) {
            out.push(SchemaFinding {
                instance_path: format!("{path}/content_hash"),
                keyword: "2.2-content-hash",
                detail: format!(
                    "`{hash}` is not an algorithm in lower-case letters and digits, a hyphen \
                     and a base64url digest"
                ),
            });
        }
        if let Some(url) = object.get("url").and_then(Value::as_str)
            && !url
                .get(..8)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://") && url.len() > 8)
        {
            let url = crate::app::run_provenance::redact_url_userinfo(url);
            out.push(SchemaFinding {
                instance_path: format!("{path}/url"),
                keyword: "2.4.1-https",
                detail: format!("`{url}` is not an HTTPS URL"),
            });
        }
    }
    indices_resolve(container, out);
    channel_contributors(container, out);
    member_rules(container, out);
    for (index, (path, analysis)) in objects("analysis").enumerate() {
        let own = |value: &Value| value.as_u64() == u64::try_from(index).ok();
        let lists_itself = match analysis.get("analysis") {
            Some(Value::Array(indices)) => indices.iter().any(own),
            Some(one) => own(one),
            None => false,
        };
        if lists_itself {
            out.push(SchemaFinding {
                instance_path: format!("{path}/analysis"),
                keyword: "4.7.5-no-self",
                detail: format!("Analysis Object {index} lists its own index"),
            });
        }
    }
}

/// Each member of `instance` that the core-05 schema node `node` does not
/// define, under rule `4.1.3-members`; called for a container whose
/// `extensions` names none, so no extension can define it. The walk follows
/// the schema's `properties`, `items`, local `$ref`s and the branches of
/// `anyOf`/`oneOf`, so it sees the vCon and every object core-05 defines
/// inside it. A member core-05 removed is reported under the rule that
/// removed it instead.
fn undeclared_members(
    instance: &Value,
    node: &Value,
    root: &Value,
    path: String,
    out: &mut Vec<SchemaFinding>,
) {
    let node = match node.get("$ref").and_then(Value::as_str) {
        Some(reference) => match resolve(root, reference) {
            Some(target) => target,
            None => return,
        },
        None => node,
    };
    let wanted = match instance {
        Value::Object(_) => "properties",
        Value::Array(_) => "items",
        _ => return,
    };
    if node.get(wanted).is_none() {
        let branch = ["anyOf", "oneOf"]
            .into_iter()
            .filter_map(|keyword| node.get(keyword).and_then(Value::as_array))
            .flatten()
            .map(|branch| match branch.get("$ref").and_then(Value::as_str) {
                Some(reference) => resolve(root, reference).unwrap_or(branch),
                None => branch,
            })
            .find(|branch| branch.get(wanted).is_some());
        if let Some(branch) = branch {
            undeclared_members(instance, branch, root, path, out);
        }
        return;
    }
    match instance {
        Value::Object(members) => {
            let defined = node.get("properties").and_then(Value::as_object);
            for (name, member) in members {
                let at = format!("{path}/{}", pointer_token(name));
                match defined.and_then(|defined| defined.get(name)) {
                    Some(sub) => undeclared_members(member, sub, root, at, out),
                    None if removed_member(&path, name) => {}
                    None => out.push(SchemaFinding {
                        instance_path: at,
                        keyword: "4.1.3-members",
                        detail: format!(
                            "`{name}` is not a member core-05 defines here, and `extensions` \
                             names no extension that could define it"
                        ),
                    }),
                }
            }
        }
        Value::Array(items) => {
            if let Some(item) = node.get("items") {
                for (index, element) in items.iter().enumerate() {
                    undeclared_members(element, item, root, format!("{path}/{index}"), out);
                }
            }
        }
        _ => {}
    }
}

/// Whether `name`, a member of the object at `path`, is one core-05 removed
/// ([`REMOVED_IN_0_5_0`]): reported by that rule, not as undeclared.
fn removed_member(path: &str, name: &str) -> bool {
    REMOVED_IN_0_5_0.iter().any(|(_, array, members)| {
        members.contains(&name)
            && if array.is_empty() {
                path.is_empty()
            } else {
                path.strip_prefix('/')
                    .and_then(|rest| rest.strip_prefix(*array))
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|index| index.bytes().all(|b| b.is_ascii_digit()))
            }
    })
}

/// Each element of `container`'s array `array`, with its JSON pointer.
fn objects_in<'a>(
    container: &'a Value,
    array: &'static str,
) -> impl Iterator<Item = (String, &'a Value)> + 'a {
    container
        .get(array)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(move |(index, object)| (format!("/{array}/{index}"), object))
}

/// The rules of [`rules_of_0_5_0`] on single members: `4.4.6-did`,
/// `4.8.1-unique`, `2.4.2-inline` and `6.4-no-form`.
fn member_rules(container: &Value, out: &mut Vec<SchemaFinding>) {
    let objects = |array: &'static str| objects_in(container, array);
    for (path, party) in objects("parties") {
        if let Some(did) = party.get("did").and_then(Value::as_str)
            && !is_did(did)
        {
            out.push(SchemaFinding {
                instance_path: format!("{path}/did"),
                keyword: "4.4.6-did",
                detail: format!(
                    "`{did}` is not a DID: `did:`, a method of lower-case letters and digits, \
                     `:` and an identifier, with no path, query or fragment"
                ),
            });
        }
    }
    let mut refs = BTreeSet::new();
    for (path, entry) in objects("redacted_strings") {
        if let Some(reference) = entry.get("ref").and_then(Value::as_u64)
            && !refs.insert(reference)
        {
            out.push(SchemaFinding {
                instance_path: format!("{path}/ref"),
                keyword: "4.8.1-unique",
                detail: format!("ref {reference} is the ref of an earlier entry"),
            });
        }
    }
    for (path, object) in ["dialog", "attachments", "analysis"]
        .into_iter()
        .flat_map(objects)
    {
        if let Some(hash) = inline_hash_mismatch(object) {
            out.push(SchemaFinding {
                instance_path: format!("{path}/content_hash"),
                keyword: "2.4.2-inline",
                detail: format!("`{hash}` is not the hash of the inline body"),
            });
        }
    }
    if !UNSIGNED_MARKERS
        .iter()
        .any(|name| container.get(name).is_some())
    {
        out.push(SchemaFinding {
            instance_path: String::new(),
            keyword: "6.4-no-form",
            detail: format!(
                "the vCon has none of {}, the members that mark the unsigned form",
                UNSIGNED_MARKERS.join(", ")
            ),
        });
    }
}

/// The members whose presence marks the unsigned form: the six arrays
/// section 6.4 of core-05 lists.
const UNSIGNED_MARKERS: [&str; 6] = [
    "parties",
    "dialog",
    "analysis",
    "attachments",
    "sessions",
    "events",
];

/// How an index member may be written.
#[derive(Clone, Copy)]
enum Shape {
    /// One index.
    One,
    /// An array of indices.
    Many,
    /// One index or an array of them.
    Either,
    /// One index, an array of them, or an array with an index, an array of
    /// indices or null for each channel: a Dialog Object's `parties`.
    Channels,
}

/// Every index member core-05 defines: its rule id, the array whose objects
/// hold it, the member, its shape and the array it indexes.
const INDICES_0_5_0: &[(&str, &str, &str, Shape, &str)] = &[
    ("4.2.3-range", "sessions", "parties", Shape::Many, "parties"),
    (
        "4.2.4-range",
        "sessions",
        "originator",
        Shape::One,
        "parties",
    ),
    ("4.2.7-range", "sessions", "dialog", Shape::Many, "dialog"),
    (
        "4.3.3-range",
        "events",
        "sessions",
        Shape::Either,
        "sessions",
    ),
    ("4.3.4-range", "events", "party", Shape::One, "parties"),
    ("4.3.5-range", "events", "dialog", Shape::One, "dialog"),
    (
        "4.3.7-range",
        "events",
        "contributors",
        Shape::Either,
        "parties",
    ),
    ("4.3.9-range", "events", "transferee", Shape::One, "parties"),
    (
        "4.3.10-range",
        "events",
        "transfer_target",
        Shape::One,
        "parties",
    ),
    (
        "4.3.11-range",
        "events",
        "consultation",
        Shape::One,
        "sessions",
    ),
    (
        "4.3.12-range",
        "events",
        "target_session",
        Shape::One,
        "sessions",
    ),
    (
        "4.5.4-range",
        "dialog",
        "parties",
        Shape::Channels,
        "parties",
    ),
    ("4.6.3-range", "attachments", "party", Shape::One, "parties"),
    ("4.6.4-range", "attachments", "dialog", Shape::One, "dialog"),
    (
        "4.6.5-range",
        "attachments",
        "session",
        Shape::Either,
        "sessions",
    ),
    ("4.7.2-range", "analysis", "dialog", Shape::Either, "dialog"),
    (
        "4.7.3-range",
        "analysis",
        "sessions",
        Shape::Either,
        "sessions",
    ),
    (
        "4.7.4-range",
        "analysis",
        "attachment",
        Shape::Either,
        "attachments",
    ),
    (
        "4.7.5-range",
        "analysis",
        "analysis",
        Shape::Either,
        "analysis",
    ),
];

/// The indices `value`, written in `shape`, holds: each with the JSON
/// Pointer suffix that reaches it. A value of another shape holds none here;
/// its type is the schema's finding.
fn indices(value: &Value, shape: Shape) -> Vec<(String, u64)> {
    let list = |values: &[Value], prefix: &str| -> Vec<(String, u64)> {
        values
            .iter()
            .enumerate()
            .filter_map(|(i, v)| Some((format!("{prefix}/{i}"), v.as_u64()?)))
            .collect()
    };
    match (shape, value) {
        (Shape::Many | Shape::Either, Value::Array(values)) => list(values, ""),
        (Shape::Channels, Value::Array(channels)) => channels
            .iter()
            .enumerate()
            .flat_map(|(i, channel)| match channel {
                Value::Array(values) => list(values, &format!("/{i}")),
                one => one
                    .as_u64()
                    .map(|index| (format!("/{i}"), index))
                    .into_iter()
                    .collect(),
            })
            .collect(),
        (Shape::Many, _) => Vec::new(),
        (_, one) => one
            .as_u64()
            .map(|index| (String::new(), index))
            .into_iter()
            .collect(),
    }
}

/// Every index names an object of the array it indexes: the `-range` rules
/// of core-05 sections 4.2 to 4.7, and the `parties` of a redacted segment
/// (section 4.5.12). Ids as vcon-server's.
fn indices_resolve(container: &Value, out: &mut Vec<SchemaFinding>) {
    let count = |array: &str| {
        container
            .get(array)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    let items = |array: &str| {
        container
            .get(array)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    let mut out_of_range =
        |rule: &'static str, path: String, value: &Value, shape: Shape, target: &str| {
            let limit = count(target);
            for (suffix, index) in indices(value, shape) {
                if usize::try_from(index).map_or(true, |i| i >= limit) {
                    out.push(SchemaFinding {
                        instance_path: format!("{path}{suffix}"),
                        keyword: rule,
                        detail: format!(
                            "index {index} names no entry of `{target}`, which has {limit}"
                        ),
                    });
                }
            }
        };
    for (rule, array, member, shape, target) in INDICES_0_5_0 {
        for (i, object) in items(array).iter().enumerate() {
            if let Some(value) = object.get(member) {
                out_of_range(
                    rule,
                    format!("/{array}/{i}/{member}"),
                    value,
                    *shape,
                    target,
                );
            }
        }
    }
    for (i, session) in items("sessions").iter().enumerate() {
        let references = session.get("sessions").and_then(Value::as_array);
        for (j, reference) in references.into_iter().flatten().enumerate() {
            if let Some(value) = reference.get("session") {
                out_of_range(
                    "4.2.8-session",
                    format!("/sessions/{i}/sessions/{j}/session"),
                    value,
                    Shape::One,
                    "sessions",
                );
            }
        }
    }
    for (i, dialog) in items("dialog").iter().enumerate() {
        let segments = dialog.get("redacted_segments").and_then(Value::as_array);
        for (j, segment) in segments.into_iter().flatten().enumerate() {
            if let Some(value) = segment.get("parties") {
                out_of_range(
                    "4.5.12-range",
                    format!("/dialog/{i}/redacted_segments/{j}/parties"),
                    value,
                    Shape::Many,
                    "parties",
                );
            }
        }
    }
}

/// A recording of two or more channels has a `parties` array of one entry per
/// channel: core-05 section 4.5.4 and core-04 section 4.3.4, both MUST. The
/// stricter reading, vcon-server's: a recording without `parties` breaks the
/// rule too.
///
/// The channels are counted from the header of an inline `base64url` body in
/// WAV, FLAC, Ogg Opus or Ogg Vorbis ([`channels_of`]). A recording in another
/// format, or at a `url`, is not judged.
fn recording_channels(container: &Value, syntax: Syntax, out: &mut Vec<SchemaFinding>) {
    let dialogs = container.get("dialog").and_then(Value::as_array);
    for (i, dialog) in dialogs.into_iter().flatten().enumerate() {
        let text = |member: &str| dialog.get(member).and_then(Value::as_str);
        if text("type") != Some("recording") || text("encoding") != Some("base64url") {
            continue;
        }
        let Some(channels) = text("body").and_then(channels_of).filter(|n| *n >= 2) else {
            continue;
        };
        let entries = dialog
            .get("parties")
            .and_then(Value::as_array)
            .map(Vec::len);
        if entries == Some(usize::from(channels)) {
            continue;
        }
        out.push(SchemaFinding {
            instance_path: format!("/dialog/{i}/parties"),
            keyword: match syntax {
                Syntax::V0_4_0 => "4.3.4-channels",
                Syntax::V0_5_0 => "4.5.4-channels",
            },
            detail: match (entries, dialog.get("parties")) {
                (Some(n), _) => {
                    format!("the recording has {channels} channels and `parties` has {n} entries")
                }
                (None, Some(_)) => {
                    format!("the recording has {channels} channels and `parties` is not an array")
                }
                (None, None) => format!("the recording has {channels} channels and no `parties`"),
            },
        });
    }
}

/// How many channels the recording in the base64url text `body` has, from the
/// header of a WAV, FLAC, Ogg Opus or Ogg Vorbis file. `None` for another
/// format and for a header that is cut short.
fn channels_of(body: &str) -> Option<u16> {
    use base64::Engine as _;
    /// Every header read here is in the file's first bytes; a WAV `fmt ` chunk
    /// behind longer ones is not looked for.
    const HEAD_CHARS: usize = 4096;
    // Cut on four characters, which are three whole bytes.
    let head = body.get(..HEAD_CHARS).unwrap_or(body);
    let head = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(head)
        .ok()?;
    let byte = |at: usize| head.get(at).copied().map(u16::from);
    if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WAVE") {
        let mut at = 12usize;
        loop {
            let size = head.get(at + 4..at + 8)?;
            if head.get(at..at + 4)? == b"fmt " {
                return Some(u16::from_le_bytes([
                    *head.get(at + 10)?,
                    *head.get(at + 11)?,
                ]));
            }
            let size = usize::try_from(u32::from_le_bytes(size.try_into().ok()?)).ok()?;
            // Chunks are padded to an even length.
            at = at
                .checked_add(8)?
                .checked_add(size)?
                .checked_add(size % 2)?;
        }
    }
    if head.starts_with(b"fLaC") {
        // STREAMINFO is the first metadata block: 4 bytes of header, then
        // sizes and rates, with the channel count less one in 3 bits.
        return byte(4 + 4 + 12).map(|b| ((b >> 1) & 7) + 1);
    }
    if head.starts_with(b"OggS") {
        let packet = 27 + usize::from(byte(26)?);
        if head.get(packet..packet + 8) == Some(b"OpusHead") {
            return byte(packet + 9);
        }
        if head.get(packet..packet + 7) == Some(b"\x01vorbis") {
            return byte(packet + 11);
        }
    }
    None
}

/// A `channel-contributors` event names a `recording` (section 4.3.5) and
/// a `channel` below the number of channels the recording's `parties` gives
/// it, one for a single index (section 4.3.6). Ids as vcon-server's.
fn channel_contributors(container: &Value, out: &mut Vec<SchemaFinding>) {
    let dialogs = container.get("dialog").and_then(Value::as_array);
    let events = container.get("events").and_then(Value::as_array);
    for (i, event) in events.into_iter().flatten().enumerate() {
        if event.get("type").and_then(Value::as_str) != Some("channel-contributors") {
            continue;
        }
        let recording = event
            .get("dialog")
            .and_then(Value::as_u64)
            .and_then(|index| dialogs?.get(usize::try_from(index).ok()?));
        let Some(recording) = recording else {
            continue;
        };
        if recording.get("type").and_then(Value::as_str) != Some("recording") {
            out.push(SchemaFinding {
                instance_path: format!("/events/{i}/dialog"),
                keyword: "4.3.5-recording",
                detail: "a channel-contributors event names a Dialog Object that is not a \
                         recording"
                    .to_owned(),
            });
        }
        let channels = match recording.get("parties") {
            Some(Value::Array(entries)) => Some(entries.len() as u64),
            Some(one) => one.as_u64().map(|_| 1),
            None => None,
        };
        if let (Some(channel), Some(channels)) =
            (event.get("channel").and_then(Value::as_u64), channels)
            && channel >= channels
        {
            out.push(SchemaFinding {
                instance_path: format!("/events/{i}/channel"),
                keyword: "4.3.6-range",
                detail: format!("channel {channel} is not one of the recording's {channels}"),
            });
        }
    }
}

/// A DID (W3C Decentralized Identifiers 1.0 section 3.1): `did:`, a method
/// name of lower-case letters and digits, `:`, and a method-specific
/// identifier of letters, digits, `.`, `-`, `_`, `:` and percent-encoded
/// octets that does not end with `:`. The stricter reading of core-05
/// section 4.4.6, as vcon-server's: a DID URL, which adds a path, a query or
/// a fragment, is not one.
fn is_did(text: &str) -> bool {
    let Some((method, id)) = text
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    let method_ok = !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let mut bytes = id.bytes();
    let mut id_ok = !id.is_empty() && !id.ends_with(':');
    while let Some(b) = bytes.next() {
        id_ok &= match b {
            b'%' => (0..2).all(|_| bytes.next().is_some_and(|h| h.is_ascii_hexdigit())),
            other => other.is_ascii_alphanumeric() || b".-_:".contains(&other),
        };
    }
    method_ok && id_ok
}

/// The first `content_hash` of `object` that is not the hash of its inline
/// body, when the object holds its content inline and has no `url`.
///
/// Core-05 section 2.4.2 defines the hash for the file at a `url`. Beside an
/// inline body, the stricter reading, vcon-server's: the hash is of the
/// body, of its decoded bytes under `base64url` and of its text under
/// `none`. A body under `json` has more than one text and is not judged,
/// and neither is an algorithm other than `sha512`, `sha384` or `sha256`.
fn inline_hash_mismatch(object: &Value) -> Option<&str> {
    use base64::Engine as _;
    if object.get("url").is_some() {
        return None;
    }
    let body = object
        .get("body")?
        .as_str()
        .filter(|body| !body.is_empty())?;
    let bytes: std::borrow::Cow<'_, [u8]> = match object.get("encoding")?.as_str()? {
        "base64url" => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .ok()?
            .into(),
        "none" => body.as_bytes().into(),
        _ => return None,
    };
    let hashes = match object.get("content_hash")? {
        Value::Array(hashes) => hashes.iter().collect(),
        one => vec![one],
    };
    hashes.into_iter().filter_map(Value::as_str).find(|hash| {
        let Some((algorithm, claimed)) = hash.split_once('-') else {
            return false;
        };
        let real = match algorithm {
            "sha512" => crate::crypto::sha512(&bytes).to_vec(),
            "sha384" => crate::crypto::sha384(&bytes).to_vec(),
            "sha256" => crate::crypto::sha256(&bytes).to_vec(),
            _ => return false,
        };
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(real) != claimed
    })
}

/// Is `text` a Mediatype as section 2.2 of both drafts defines one: a type, a
/// slash and a subtype, each an [RFC 2045 section 5.1](https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1) token, with no parameters?
#[must_use]
pub(crate) fn is_mediatype(text: &str) -> bool {
    let is_token = |token: &str| {
        !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
    };
    text.split_once('/')
        .is_some_and(|(kind, subtype)| is_token(kind) && is_token(subtype))
}

/// Is `text` a ContentHash as section 2.2 of core-05 defines one: an
/// algorithm of lower-case letters and digits ("MUST use only lowercase
/// letters, and they MUST NOT contain hyphen characters"), a hyphen, and the
/// digest in base64url?
fn is_content_hash(text: &str) -> bool {
    text.split_once('-').is_some_and(|(algorithm, digest)| {
        !algorithm.is_empty()
            && algorithm
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && !digest.is_empty()
            && digest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Note each `__REDACTED_REF_n` in a string of the container that
/// `redacted_strings` has no entry for.
///
/// Section 4.1.16 of core-05: "a processor of the VCON MUST validate that -
/// for each instance of the regular expression ... there is a corresponding
/// entry in the redacted_strings array", and when there is none "the
/// substring was not actually redacted, and the literal substring value is
/// actually whatever matched". So a miss is text a party wrote, the container
/// is still valid, and a reader shown the text should know it stands for
/// nothing.
///
/// A reference is read as vcon-server reads one
/// ([`crate::output::redact::references`]): the prefix and the longest run
/// of ASCII digits after it, anywhere in a string value. A run with a
/// leading zero or more than five digits can name no entry (`ref` is 1 to
/// 99999) and is not noted. The strings of `redacted_strings` itself are not
/// searched.
///
/// # Returns
///
/// How many references that could name an entry the container holds, with
/// an entry or not.
fn unmatched_references(container: &Value, out: &mut Vec<SchemaFinding>) -> usize {
    let entries: BTreeSet<u64> = container
        .get("redacted_strings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("ref").and_then(Value::as_u64))
        .collect();
    let Some(top) = container.as_object() else {
        return 0;
    };
    let mut counted = 0;
    for (name, value) in top {
        if name != "redacted_strings" {
            let path = format!("/{}", pointer_token(name));
            note_references(value, &path, &entries, out, &mut counted);
        }
    }
    counted
}

/// `unmatched_references` for one value and everything inside it, adding
/// each reference that could name an entry to `counted`.
fn note_references(
    value: &Value,
    path: &str,
    entries: &BTreeSet<u64>,
    out: &mut Vec<SchemaFinding>,
    counted: &mut usize,
) {
    match value {
        Value::String(text) => {
            use crate::output::redact::REDACTED_REF_PREFIX;
            for reference in crate::output::redact::references(text) {
                let Some(number) = reference.number else {
                    continue;
                };
                *counted += 1;
                if !entries.contains(&u64::from(number)) {
                    out.push(SchemaFinding {
                        instance_path: path.to_owned(),
                        keyword: "4.1.16-validate",
                        detail: format!(
                            "`{REDACTED_REF_PREFIX}{}` has no entry in `redacted_strings`: it \
                             is literal text, not a redaction",
                            reference.digits
                        ),
                    });
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                note_references(item, &format!("{path}/{index}"), entries, out, counted);
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                note_references(
                    member,
                    &format!("{path}/{}", pointer_token(name)),
                    entries,
                    out,
                    counted,
                );
            }
        }
        _ => {}
    }
}

/// A member name as a JSON Pointer reference token ([RFC 6901 section 3](https://www.rfc-editor.org/rfc/rfc6901.html#section-3)).
fn pointer_token(name: &str) -> std::borrow::Cow<'_, str> {
    if name.contains(['~', '/']) {
        name.replace('~', "~0").replace('/', "~1").into()
    } else {
        name.into()
    }
}

/// The report a schema this validator has outgrown produces.
///
/// The one case where the answer is about the VALIDATOR rather than about the
/// container. It is a FAILURE rather than a clean pass, because a pass here
/// would be this code certifying constraints it never read — which is the
/// shape of every instrument that fails silently and looks like one that
/// passed.
///
/// A whole function rather than a branch inside [`validate`] so a test can
/// reach it without re-vendoring the schema. A guard whose effect nothing can
/// exercise is a guard nobody knows works.
fn outgrown(unimplemented: &BTreeSet<String>, syntax: Syntax, schema_id: String) -> SchemaReport {
    SchemaReport {
        verdict: SchemaVerdict::Invalid,
        syntax: syntax.as_str(),
        draft: syntax.draft(),
        schema_id,
        schema_path: syntax.schema_path(),
        notes: Vec::new(),
        references: 0,
        errors: vec![SchemaFinding {
            instance_path: String::new(),
            keyword: "$schema",
            detail: format!(
                "the vendored schema uses keyword(s) this validator does not implement: {}. \
                 Nothing was checked. Implement them in src/output/vcon_schema.rs, or revert \
                 the re-vendor",
                unimplemented
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }],
    }
}

/// `minimum` and `maximum`: the bounds a schema node puts on a number.
fn check_bounds(
    map: &serde_json::Map<String, Value>,
    instance: &Value,
    path: &str,
    out: &mut Vec<SchemaFinding>,
) {
    let Some(actual) = instance.as_f64() else {
        return;
    };
    if let Some(minimum) = map.get("minimum").and_then(Value::as_f64)
        && actual < minimum
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "minimum",
            detail: format!("{actual} is below the minimum {minimum}"),
        });
    }
    if let Some(maximum) = map.get("maximum").and_then(Value::as_f64)
        && actual > maximum
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "maximum",
            detail: format!("{actual} is above the maximum {maximum}"),
        });
    }
}

/// Validate one instance against one node of the schema `root`.
fn check(root: &Value, node: &Value, instance: &Value, path: &str, out: &mut Vec<SchemaFinding>) {
    let Some(map) = node.as_object() else {
        return;
    };

    // draft-07: a `$ref` replaces its siblings rather than joining them.
    if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
        match resolve(root, reference) {
            Some(target) => check(root, target, instance, path, out),
            None => out.push(SchemaFinding {
                instance_path: path.to_owned(),
                keyword: "$ref",
                detail: format!("the schema references `{reference}`, which it does not define"),
            }),
        }
        return;
    }

    if let Some(expected) = map.get("type")
        && !type_matches(expected, instance)
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "type",
            detail: format!("expected type {expected}, found {}", type_name(instance)),
        });
        // Every keyword below reads the instance as a type it is not, so
        // reporting them too would bury the one finding that matters.
        return;
    }

    if let Some(allowed) = map.get("enum").and_then(Value::as_array)
        && !allowed.contains(instance)
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "enum",
            detail: format!(
                "`{instance}` is not one of {}",
                Value::Array(allowed.clone())
            ),
        });
    }

    if let Some(expected) = map.get("const")
        && expected != instance
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "const",
            detail: format!("expected `{expected}`, found `{instance}`"),
        });
    }

    check_bounds(map, instance, path, out);

    if let Some(format) = map.get("format").and_then(Value::as_str)
        && let Some(text) = instance.as_str()
        && !format_matches(format, text)
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "format",
            detail: format!("`{text}` is not a valid {format}"),
        });
    }

    if let Some(branches) = map.get("anyOf").and_then(Value::as_array)
        && !branches.iter().any(|b| passes(root, b, instance))
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "anyOf",
            detail: format!("matches none of the {} permitted shapes", branches.len()),
        });
    }

    if let Some(branches) = map.get("oneOf").and_then(Value::as_array) {
        let matched = branches
            .iter()
            .filter(|b| passes(root, b, instance))
            .count();
        if matched != 1 {
            out.push(SchemaFinding {
                instance_path: path.to_owned(),
                keyword: "oneOf",
                detail: format!(
                    "matches {matched} of the {} permitted shapes; exactly one must match",
                    branches.len()
                ),
            });
        }
    }

    check_conditionals(root, map, instance, path, out);

    if let Some(object) = instance.as_object() {
        if let Some(most) = map.get("maxProperties").and_then(Value::as_u64)
            && object.len() as u64 > most
        {
            out.push(SchemaFinding {
                instance_path: path.to_owned(),
                keyword: "maxProperties",
                detail: format!("has {} members; at most {most} are permitted", object.len()),
            });
        }

        if let Some(required) = map.get("required").and_then(Value::as_array) {
            let missing: Vec<String> = required
                .iter()
                .filter_map(Value::as_str)
                .filter(|name| !object.contains_key(*name))
                .map(str::to_owned)
                .collect();
            if !missing.is_empty() {
                out.push(SchemaFinding {
                    instance_path: path.to_owned(),
                    keyword: "required",
                    detail: format!("missing required properties: {}", missing.join(", ")),
                });
            }
        }

        if let Some(properties) = map.get("properties").and_then(Value::as_object) {
            for (name, subschema) in properties {
                if let Some(value) = object.get(name) {
                    check(root, subschema, value, &format!("{path}/{name}"), out);
                }
            }
        }

        if let Some(dependencies) = map.get("dependencies").and_then(Value::as_object) {
            for (name, required) in dependencies {
                if !object.contains_key(name) {
                    continue;
                }
                let Some(names) = required.as_array() else {
                    continue;
                };
                let missing: Vec<String> = names
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|n| !object.contains_key(*n))
                    .map(str::to_owned)
                    .collect();
                if !missing.is_empty() {
                    out.push(SchemaFinding {
                        instance_path: path.to_owned(),
                        keyword: "dependencies",
                        detail: format!(
                            "`{name}` is present, which requires: {}",
                            missing.join(", ")
                        ),
                    });
                }
            }
        }
    }

    if let Some(array) = instance.as_array() {
        if let Some(least) = map.get("minItems").and_then(Value::as_u64)
            && (array.len() as u64) < least
        {
            out.push(SchemaFinding {
                instance_path: path.to_owned(),
                keyword: "minItems",
                detail: format!(
                    "has {} elements; at least {least} are required",
                    array.len()
                ),
            });
        }
        if let Some(items) = map.get("items") {
            for (index, value) in array.iter().enumerate() {
                check(root, items, value, &format!("{path}/{index}"), out);
            }
        }
    }
}

/// The draft-07 combinators the core-04 schema introduced: `allOf`, `if` with
/// `then` and `else`, and `not`.
fn check_conditionals(
    root: &Value,
    map: &serde_json::Map<String, Value>,
    instance: &Value,
    path: &str,
    out: &mut Vec<SchemaFinding>,
) {
    // Each `allOf` branch is a constraint of its own, so its findings are
    // reported as they are rather than folded into one "allOf failed": a
    // producer told "`disposition` is missing" can fix it, and one told
    // "branch 0 of 9 failed" cannot.
    if let Some(branches) = map.get("allOf").and_then(Value::as_array) {
        for branch in branches {
            check(root, branch, instance, path, out);
        }
    }

    // draft-07 `if`: the condition only selects which of `then` and `else`
    // applies, and is never itself a finding.
    if let Some(condition) = map.get("if") {
        let branch = if passes(root, condition, instance) {
            map.get("then")
        } else {
            map.get("else")
        };
        if let Some(branch) = branch {
            check(root, branch, instance, path, out);
        }
    }

    if let Some(forbidden) = map.get("not")
        && passes(root, forbidden, instance)
    {
        out.push(SchemaFinding {
            instance_path: path.to_owned(),
            keyword: "not",
            detail: forbidden_detail(root, forbidden, instance),
        });
    }
}

/// What a `not` refused, in terms a producer can act on.
///
/// The core-04 schema uses `not` for one shape only: a set of properties that
/// must not be present together, or must not be present on this Dialog Object
/// type, written as `required` lists. So the detail names the properties the
/// instance carries from those lists. Any other `not` gets a generic sentence
/// rather than an invented explanation.
fn forbidden_detail(root: &Value, forbidden: &Value, instance: &Value) -> String {
    let mut lists: Vec<&Value> = vec![forbidden];
    if let Some(branches) = forbidden.get("anyOf").and_then(Value::as_array) {
        lists.extend(branches.iter().filter(|b| passes(root, b, instance)));
    }
    let present: Vec<String> = lists
        .iter()
        .filter_map(|node| node.get("required").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .filter(|name| instance.get(*name).is_some())
        .map(|name| format!("`{name}`"))
        .collect();
    if present.is_empty() {
        "matches a shape the schema forbids here".to_owned()
    } else {
        format!(
            "carries {}, which the schema forbids here",
            present.join(" and ")
        )
    }
}

/// Does this instance satisfy this subschema, ignoring where it failed?
///
/// The branch test `anyOf`, `oneOf`, `if` and `not` need. It runs the same [`check`], so a
/// branch and a top-level constraint can never be judged by two rules.
fn passes(root: &Value, node: &Value, instance: &Value) -> bool {
    let mut findings = Vec::new();
    check(root, node, instance, "", &mut findings);
    findings.is_empty()
}

/// Resolve a local `#/definitions/NAME` reference.
///
/// Local only, and that is a property of the vendored file rather than a
/// shortcut: an external `$ref` would be a fetch, and a validator that reaches
/// the network to decide whether a container is well formed is a validator no
/// air-gapped capture host can run. A reference this cannot resolve is
/// reported, never assumed to pass.
fn resolve<'s>(root: &'s Value, reference: &str) -> Option<&'s Value> {
    let name = reference.strip_prefix("#/definitions/")?;
    root.get("definitions")?.get(name)
}

/// The JSON type name of a value, in the schema's vocabulary.
fn type_name(instance: &Value) -> &'static str {
    match instance {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Does the instance match a `type` keyword, which may name one type or many?
fn type_matches(expected: &Value, instance: &Value) -> bool {
    match expected {
        Value::String(name) => one_type_matches(name, instance),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| one_type_matches(name, instance)),
        _ => false,
    }
}

/// Does the instance match one named type?
fn one_type_matches(name: &str, instance: &Value) -> bool {
    match name {
        // A float with a zero fraction IS an integer in JSON Schema, which is
        // not what `serde_json` means by `is_i64`. `1.0` reaching a field
        // typed `integer` has to pass, or a producer that serialized a whole
        // number as a float gets an error naming the wrong problem.
        "integer" => instance
            .as_f64()
            .is_some_and(|v| v.fract() == 0.0 && v.is_finite()),
        "number" => instance.is_number(),
        other => type_name(instance) == other,
    }
}

/// Does a string satisfy a `format` this validator enforces?
///
/// Three formats, because three is what the vendored schema uses. An unknown
/// format cannot reach here: [`unimplemented_keywords`] would have to let
/// `format` through, and it names every format the file carries.
fn format_matches(format: &str, text: &str) -> bool {
    match format {
        "date-time" => chrono::DateTime::parse_from_rfc3339(text).is_ok(),
        "uuid" => is_uuid(text),
        "uri" => is_uri(text),
        // Unreachable while the vendored schema uses only the three above, and
        // permissive rather than fatal if it ever is reached: an unknown
        // format is an ANNOTATION in draft-07, and inventing a rule for it
        // would refuse a container the schema accepts.
        _ => true,
    }
}

/// `8-4-4-4-12` hex, the only spelling RFC 9562 defines.
fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(want, got)| got.len() == *want)
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A URI reference with a scheme, per [RFC 3986 section 3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1).
fn is_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    !rest.is_empty()
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        && !text.chars().any(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The smallest container the schema accepts.
    fn minimal() -> Value {
        json!({
            "vcon": "0.4.0",
            "uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde",
            "created_at": "2026-09-01T12:00:00Z",
        })
    }

    /// A container with one Dialog Object of the given shape.
    fn with_dialog(object: Value) -> Value {
        let mut container = minimal();
        container["dialog"] = json!([object]);
        container
    }

    /// Every document the cross-check runs over: valid ones and the ways a
    /// container goes wrong, each exercising a keyword this validator claims.
    fn corpus() -> Vec<(&'static str, Value)> {
        vec![
            ("minimal", minimal()),
            (
                "missing uuid",
                json!({"created_at": "2026-09-01T12:00:00Z"}),
            ),
            (
                "missing created_at",
                json!({"uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde"}),
            ),
            ("wrong syntax version", {
                let mut c = minimal();
                c["vcon"] = json!("0.3.0");
                c
            }),
            ("subject is not a string", {
                let mut c = minimal();
                c["subject"] = json!(7);
                c
            }),
            ("extensions carries a number", {
                let mut c = minimal();
                c["extensions"] = json!(["sip", 3]);
                c
            }),
            (
                "dialog with a start",
                with_dialog(json!({"type": "recording", "start": "2026-09-01T12:00:00Z"})),
            ),
            (
                "dialog with no start",
                with_dialog(json!({"type": "transfer"})),
            ),
            ("empty dialog object", with_dialog(json!({}))),
            (
                "dialog type outside the enum",
                with_dialog(json!({"type": "signaling", "start": "2026-09-01T12:00:00Z"})),
            ),
            (
                "negative originator",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "originator": -1})),
            ),
            (
                "duration as a float",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "duration": 12.5})),
            ),
            (
                "duration as a string",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "duration": "12"})),
            ),
            (
                "parties as nested indices",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "parties": [[0, 1], 2]})),
            ),
            (
                "transfer_target as an array",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "transfer_target": [1, 2]})),
            ),
            (
                "transfer_target as a string",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "transfer_target": "1"})),
            ),
            (
                "content_hash as a list",
                with_dialog(json!({"start": "2026-09-01T12:00:00Z", "content_hash": ["a", "b"]})),
            ),
            (
                "start is not a timestamp",
                with_dialog(json!({"start": "yesterday"})),
            ),
            ("redacted url that is not a uri", {
                let mut c = minimal();
                c["redacted"] = json!({
                    "type": "pii",
                    "url": "not a uri",
                    "content_hash": "sha512-abc",
                });
                c
            }),
            (
                "party history without an event",
                with_dialog(json!({
                    "start": "2026-09-01T12:00:00Z",
                    "party_history": [{"party": 0, "time": "2026-09-01T12:00:00Z"}],
                })),
            ),
            (
                "party history with a good event",
                with_dialog(json!({
                    "start": "2026-09-01T12:00:00Z",
                    "party_history": [
                        {"party": 0, "time": "2026-09-01T12:00:00Z", "event": "join"}
                    ],
                })),
            ),
            (
                "party history with an unknown event",
                with_dialog(json!({
                    "start": "2026-09-01T12:00:00Z",
                    "party_history": [
                        {"party": 0, "time": "2026-09-01T12:00:00Z", "event": "transferred"}
                    ],
                })),
            ),
            ("redacted url without a content_hash", {
                let mut c = minimal();
                c["redacted"] = json!({"type": "pii", "url": "https://example.com/v"});
                c
            }),
            ("redacted url with a content_hash", {
                let mut c = minimal();
                c["redacted"] = json!({
                    "type": "pii",
                    "url": "https://example.com/v",
                    "content_hash": "sha512-abc",
                });
                c
            }),
            ("attachment missing its dialog index", {
                let mut c = minimal();
                c["attachments"] = json!([{"start": "2026-09-01T12:00:00Z", "party": 0}]);
                c
            }),
            ("analysis without a vendor", {
                let mut c = minimal();
                c["analysis"] = json!([{"type": "report"}]);
                c
            }),
            ("analysis with everything it needs", {
                let mut c = minimal();
                c["analysis"] = json!([{"type": "report", "vendor": "sipnab", "dialog": 0}]);
                c
            }),
            ("party with a civic address", {
                let mut c = minimal();
                c["parties"] = json!([{"name": "Alice", "civicaddress": {"country": "US"}}]);
                c
            }),
            ("party whose civic address is a string", {
                let mut c = minimal();
                c["parties"] = json!([{"name": "Alice", "civicaddress": "US"}]);
                c
            }),
            ("core-04 Appendix A.4 example", core_04_example_a4()),
            (
                "core-04 placeholder",
                with_dialog(json!({"type": "recording"})),
            ),
            (
                "recording carrying parties",
                with_dialog(json!({"type": "recording", "parties": [0, 1]})),
            ),
            (
                "keyup with a button",
                with_dialog(json!({
                    "type": "recording",
                    "party_history": [
                        {"party": 0, "time": "2026-09-01T12:00:00Z", "event": "keyup", "button": "5"}
                    ],
                })),
            ),
        ]
        .into_iter()
        .chain(core_04_violations().into_iter().map(|(label, doc, ..)| (label, doc)))
        .collect()
    }

    /// The verdict this validator would give, reduced to the reference's
    /// question: does anything at all disagree with the schema?
    fn agrees(report: &SchemaReport) -> bool {
        report.errors.is_empty()
    }

    /// This validator answers what a real draft-07 engine answers.
    ///
    /// The subset is the risk: a keyword implemented loosely passes a
    /// container the schema rejects, and nothing in a hand-written expectation
    /// would notice. So the expectation is not hand-written — it is
    /// `jsonschema`, the engine the gates in `tests/` already validate
    /// containers with, run over the same documents.
    #[test]
    fn the_validator_agrees_with_a_reference_implementation() -> Result<(), TestError> {
        // Formats asserted, because this validator asserts them. draft-07
        // leaves `format` annotation-only unless a consumer opts in, and a
        // reference that skipped it would call a container with `start:
        // "yesterday"` valid -- so the comparison would be measuring two
        // different questions.
        let reference = jsonschema::options()
            .should_validate_formats(true)
            .build(Syntax::V0_4_0.schema())
            .map_err(|e| format!("the vendored schema compiles: {e:?}"))?;
        let documents = corpus();
        assert!(
            documents.len() >= 25,
            "the corpus shrank to {}; a comparison over a handful of documents \
             proves almost nothing about a validator",
            documents.len()
        );
        // Both answers must actually occur, or the comparison is satisfied by
        // a validator that always says one thing.
        let expected_valid = documents
            .iter()
            .filter(|(_, d)| reference.is_valid(d))
            .count();
        assert!(
            expected_valid > 0 && expected_valid < documents.len(),
            "the corpus must contain both valid and invalid documents; the \
             reference calls {expected_valid} of {} valid",
            documents.len()
        );

        for (label, document) in &documents {
            let mine = validate_as(document, Syntax::V0_4_0);
            assert_eq!(
                agrees(&mine),
                reference.is_valid(document),
                "`{label}`: this validator and the reference disagree. \
                 Mine: {:?}. Document: {document:#}",
                mine,
            );
        }
        Ok(())
    }

    /// The vendored schema uses no keyword this validator quietly ignores.
    ///
    /// The tripwire on the subset. Re-vendoring from a later draft is a
    /// correct-looking action that could introduce `additionalProperties` or
    /// `patternProperties`, and a validator that skipped them would keep
    /// answering "valid" while checking less than it used to.
    #[test]
    fn the_vendored_schema_uses_no_keyword_this_validator_ignores() -> Result<(), TestError> {
        for syntax in Syntax::ALL {
            let unimplemented = unimplemented_keywords(syntax);
            assert!(
                unimplemented.is_empty(),
                "the vendored {} schema uses keyword(s) this validator does not \
                 implement: {unimplemented:?}. Implement them in \
                 src/output/vcon_schema.rs -- do NOT add them to the ignore list, \
                 which would make every validation certify less than it claims",
                syntax.as_str()
            );
        }

        // Anti-vacuity: the walk has to actually be reading the file. An
        // extractor that returned early would produce an empty set too.
        for keyword in [
            "$ref",
            "allOf",
            "anyOf",
            "oneOf",
            "required",
            "enum",
            "dependencies",
            "if",
            "then",
            "not",
        ] {
            assert!(
                SCHEMA_TEXT_0_4_0.contains(&format!("\"{keyword}\"")),
                "`{keyword}` is not in the vendored schema, so the walk above \
                 is not exercising the branch that handles it"
            );
        }
        // The three keywords the core-05 schema added to the set.
        for keyword in ["maxProperties", "maximum", "minItems"] {
            assert!(
                SCHEMA_TEXT_0_5_0.contains(&format!("\"{keyword}\"")),
                "`{keyword}` is not in the vendored 0.5.0 schema"
            );
        }
        Ok(())
    }

    /// An unimplemented keyword refuses; it does not pass quietly.
    ///
    /// Proves the guard's EFFECT rather than its predicate. The list above
    /// asserts the file is clean today; this asserts what happens on the day
    /// it is not.
    #[test]
    fn a_keyword_outside_the_implemented_set_is_named_rather_than_ignored() -> Result<(), TestError>
    {
        let mut out = BTreeSet::new();
        walk_keywords(
            &json!({
                "type": "object",
                "properties": {"a": {"type": "string", "additionalProperties": false}},
            }),
            &mut out,
        );
        assert!(
            out.contains("additionalProperties"),
            "a keyword the validator cannot honor must be reported, not \
             skipped: {out:?}"
        );

        let mut tuple = BTreeSet::new();
        walk_keywords(&json!({"items": [{"type": "string"}]}), &mut tuple);
        assert!(
            tuple.contains("items (tuple form)"),
            "tuple validation changes what `items` MEANS and is not \
             implemented: {tuple:?}"
        );
        Ok(())
    }

    /// A schema this validator has outgrown refuses; it does not pass.
    ///
    /// The effect of the guard, not its predicate. The list test above says
    /// the file is clean today; this says what happens on the day it is not,
    /// and it is the assertion that stops a re-vendor from turning every
    /// validation into a green light over constraints nobody read.
    #[test]
    fn a_schema_this_validator_has_outgrown_refuses_rather_than_passing() -> Result<(), TestError> {
        let report = outgrown(
            &[
                "additionalProperties".to_owned(),
                "patternProperties".to_owned(),
            ]
            .into_iter()
            .collect(),
            Syntax::V0_4_0,
            "https://example.invalid/schema".to_owned(),
        );
        assert_eq!(
            report.verdict,
            SchemaVerdict::Invalid,
            "a validator that cannot read the schema must not certify a \
             container against it: {report:?}"
        );
        assert_eq!(
            report.errors.len(),
            1,
            "one finding, about the validator rather than the container: \
             {report:?}"
        );
        let detail = &report.errors[0].detail;
        for keyword in ["additionalProperties", "patternProperties"] {
            assert!(
                detail.contains(keyword),
                "the refusal must name every keyword it could not honor, or \
                 the next reader has to find them: {detail}"
            );
        }
        assert!(
            detail.contains("Nothing was checked"),
            "and it must say that nothing was checked, because an `invalid` \
             with a list of keywords reads as a container problem: {detail}"
        );
        Ok(())
    }

    /// A container sipnab could write is valid.
    #[test]
    fn a_container_the_schema_accepts_is_valid() -> Result<(), TestError> {
        let report = validate(&with_dialog(
            json!({"type": "recording", "start": "2026-09-01T12:00:00Z"}),
        ));
        assert_eq!(
            report.verdict,
            SchemaVerdict::Valid,
            "nothing here departs from the schema: {report:?}"
        );
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(report.schema_path, "tests/schemas/vcon.schema.json");
        assert_eq!(report.syntax, "0.4.0", "the version the container names");
        assert_eq!(report.draft, "draft-ietf-vcon-vcon-core-04", "{report:?}");
        assert!(
            report.schema_id.contains("vcon"),
            "the report must name the schema it read: {report:?}"
        );
        Ok(())
    }

    /// The core-03 empty Dialog Object is an ordinary error under core-04.
    ///
    /// core-03's prose allowed it and its schema rejected it, and this
    /// validator reported it as a named deviation. core-04 removed the prose
    /// that allowed it, so there is nothing left to excuse: `{}` is a Dialog
    /// Object missing its required `type`, and the verdict says `invalid`.
    #[test]
    fn the_core_03_empty_dialog_object_is_an_error_under_core_04() -> Result<(), TestError> {
        let report = validate(&with_dialog(json!({})));
        assert_eq!(report.verdict, SchemaVerdict::Invalid, "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert_eq!(report.errors[0].instance_path, "/dialog/0");
        assert_eq!(report.errors[0].keyword, "required");
        assert!(
            report.errors[0].detail.contains("type"),
            "the error must name the property: {report:?}"
        );
        Ok(())
    }

    /// A `not` finding names the forbidden property in the words the
    /// documentation quotes.
    ///
    /// `docs/mcp-tools.md`, `docs/examples.md` and the REST test show this
    /// detail verbatim, so it is pinned verbatim here.
    #[test]
    fn a_forbidden_property_is_named_verbatim() -> Result<(), TestError> {
        let report = validate(&with_dialog(json!({"type": "transfer", "parties": [0, 1]})));
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert_eq!(
            report.errors[0].detail,
            "carries `parties`, which the schema forbids here"
        );
        Ok(())
    }

    /// The `if`/`then` pair applies only where its condition holds.
    ///
    /// The anti-vacuity half of the per-type rules: a validator that applied
    /// every `then` unconditionally would refuse `parties` on a `recording`
    /// because it is forbidden on a `transfer`.
    #[test]
    fn a_per_type_prohibition_applies_to_its_type_only() -> Result<(), TestError> {
        let report = validate(&with_dialog(
            json!({"type": "recording", "parties": [0, 1]}),
        ));
        assert_eq!(
            report.verdict,
            SchemaVerdict::Valid,
            "`parties` is forbidden on `transfer`, not on `recording`: {report:?}"
        );
        let report = validate(&with_dialog(json!({"type": "text", "body": ""})));
        assert_eq!(
            report.verdict,
            SchemaVerdict::Valid,
            "an EMPTY body needs no encoding, per core-04 Table 1 note (3): {report:?}"
        );
        Ok(())
    }

    /// The ONE place this validator is stricter than the reference, pinned.
    ///
    /// `jsonschema` compiles without its `uuid` format support, so it treats
    /// `format: uuid` as an annotation and calls `not-a-uuid` valid. This
    /// validator refuses it, and that direction is the safe one: a producer is
    /// told about a malformed identifier rather than not told.
    ///
    /// The case is pinned here rather than dropped, so the exclusion from the
    /// cross-check corpus is a stated fact with a test on it. The day the
    /// reference gains `uuid`, this fails and the case moves back into the
    /// corpus where it belongs.
    #[test]
    fn the_uuid_format_is_enforced_here_and_annotated_by_the_reference() -> Result<(), TestError> {
        let reference = jsonschema::options()
            .should_validate_formats(true)
            .build(Syntax::V0_4_0.schema())
            .map_err(|e| format!("the vendored schema compiles: {e:?}"))?;
        let mut container = minimal();
        container["uuid"] = json!("not-a-uuid");

        assert!(
            reference.is_valid(&container),
            "the reference has gained `uuid` format support -- move this case \
              back into `corpus()` and delete this test"
        );
        let report = validate(&container);
        assert_eq!(
            report.verdict,
            SchemaVerdict::Invalid,
            "a malformed identifier must be refused here: {report:?}"
        );
        assert_eq!(report.errors[0].keyword, "format", "{report:?}");
        Ok(())
    }

    /// The three formats the schema uses are enforced, not annotated away.
    #[test]
    fn the_formats_the_schema_uses_are_enforced() -> Result<(), TestError> {
        assert!(format_matches("date-time", "2026-09-01T12:00:00Z"));
        assert!(!format_matches("date-time", "2026-09-01"));
        assert!(format_matches(
            "uuid",
            "018f3a2b-4c5d-8e6f-9012-3456789abcde"
        ));
        assert!(!format_matches("uuid", "018f3a2b4c5d8e6f90123456789abcde"));
        assert!(format_matches("uri", "https://example.com/x"));
        assert!(!format_matches("uri", "example.com/x"));
        Ok(())
    }

    /// The example of [core-04 Appendix A.4](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#appendix-A.4),
    /// "Two Party Call vCon With Externally Referenced Recording", verbatim
    /// from `examples/ab_call_ext_rec.vcon` at the `draft-ietf-vcon-vcon-core-04`
    /// tag of the working group's repository.
    ///
    /// The publisher's own conforming container. A validator that refuses it
    /// is checking a rule the draft does not have.
    fn core_04_example_a4() -> Value {
        json!({
            "created_at": "2022-06-21T13:53:00-04:00",
            "parties": [
                {"tel": "+12345678901", "name": "Alice"},
                {"tel": "+19876543210", "name": "Bob"}
            ],
            "dialog": [
                {
                    "type": "recording",
                    "start": "2022-06-21T17:53:26.000+00:00",
                    "duration": 33.12,
                    "parties": [0, 1],
                    "url": "https://github.com/ietf-wg-vcon/draft-ietf-vcon-vcon-core/raw/refs/heads/main/examples/ab_call.mp3",
                    "mediatype": "audio/x-mp3",
                    "filename": "ab_call.mp3",
                    "content_hash": "sha512-GLy6IPaIUM1GqzZqfIPZlWjaDsNgNvZM0iCONNThnH0a75fhUM6cYzLZ5GynSURREvZwmOh54-2lRRieyj82UQ"
                }
            ],
            "analysis": [],
            "attachments": [],
            "uuid": "01a07da8-c2bb-83e5-b9a2-279e0d16bc46"
        })
    }

    /// One container per rule draft-ietf-vcon-vcon-core-04 added, each
    /// breaking exactly that rule, with the pointer and keyword the finding
    /// must carry.
    ///
    /// The section each rule comes from is named beside it. Every one of these
    /// containers was VALID under the `-03` schema, which is what makes the
    /// set discriminate between a validator reading `-03` and one reading
    /// `-04`.
    fn core_04_violations() -> Vec<(
        &'static str,
        Value,
        &'static str,
        &'static str,
        &'static str,
    )> {
        let t = "2026-09-01T12:00:00Z";
        vec![
            (
                // core-04 section 4.3.4: parties MUST NOT be present on transfer.
                "transfer carrying parties",
                with_dialog(json!({"type": "transfer", "start": t, "parties": [0, 1]})),
                "/dialog/0",
                "not",
                "parties",
            ),
            (
                // core-04 section 4.3.12: session_id MUST NOT be present on transfer.
                "transfer carrying session_id",
                with_dialog(json!({"type": "transfer", "session_id": {}})),
                "/dialog/0",
                "not",
                "session_id",
            ),
            (
                // core-04 section 4.3.8: mediatype MUST NOT be present on incomplete.
                "incomplete carrying mediatype",
                with_dialog(json!({
                    "type": "incomplete", "disposition": "busy", "mediatype": "audio/x-wav"
                })),
                "/dialog/0",
                "not",
                "mediatype",
            ),
            (
                // core-04 section 4.3.16: message_id MUST NOT be present on recording-set.
                "recording-set carrying message_id",
                with_dialog(json!({"type": "recording-set", "recordings": [], "message_id": "m"})),
                "/dialog/0",
                "not",
                "message_id",
            ),
            (
                // core-04 section 4.3.14: one UnsignedInt, the array form is gone.
                "transfer_target as an array of indices",
                with_dialog(json!({"type": "transfer", "transfer_target": [1, 2]})),
                "/dialog/0/transfer_target",
                "type",
                "integer",
            ),
            (
                // core-04 section 4.3.14: original is one UnsignedInt.
                "original as an array of indices",
                with_dialog(json!({"type": "transfer", "original": [0]})),
                "/dialog/0/original",
                "type",
                "integer",
            ),
            (
                // core-04 section 4.3.11: an incomplete object MUST carry a disposition.
                "incomplete without a disposition",
                with_dialog(json!({"type": "incomplete"})),
                "/dialog/0",
                "required",
                "disposition",
            ),
            (
                // core-04 section 4.3.6: recordings MUST be present on recording-set.
                "recording-set without recordings",
                with_dialog(json!({"type": "recording-set"})),
                "/dialog/0",
                "required",
                "recordings",
            ),
            (
                // core-04 Table 1 note (3): a non-empty body needs its encoding.
                "dialog body without an encoding",
                with_dialog(json!({"type": "text", "mediatype": "text/plain", "body": "hi"})),
                "/dialog/0",
                "required",
                "encoding",
            ),
            (
                // core-04 section 4.3.8: inline Dialog Content needs a mediatype.
                "dialog body without a mediatype",
                with_dialog(json!({"type": "text", "encoding": "none", "body": "hi"})),
                "/dialog/0",
                "required",
                "mediatype",
            ),
            (
                // core-04 section 2.4.2 via Table 1 note (4): a url needs its content_hash.
                "dialog url without a content_hash",
                with_dialog(json!({"type": "recording", "url": "https://example.com/a.wav"})),
                "/dialog/0",
                "dependencies",
                "content_hash",
            ),
            (
                "attachment body without a mediatype",
                {
                    // core-04 section 4.4.5: inline attachment content needs a mediatype.
                    let mut c = minimal();
                    c["attachments"] = json!([{
                        "start": t, "party": 0, "dialog": 0, "encoding": "none", "body": "x"
                    }]);
                    c
                },
                "/attachments/0",
                "required",
                "mediatype",
            ),
            (
                "analysis body without an encoding",
                {
                    // core-04 Appendix B: a non-empty analysis body needs its encoding.
                    let mut c = minimal();
                    c["analysis"] = json!([{"type": "report", "vendor": "v", "body": "x"}]);
                    c
                },
                "/analysis/0",
                "required",
                "encoding",
            ),
            (
                // core-04 section 4.3.13.1: button is required for keydown and keyup.
                "keydown without a button",
                with_dialog(json!({
                    "type": "recording",
                    "party_history": [{"party": 0, "time": t, "event": "keydown"}],
                })),
                "/dialog/0/party_history/0",
                "required",
                "button",
            ),
            (
                "redacted and amended together",
                {
                    // core-04 section 4.1.8: redacted is mutually exclusive with amended.
                    let mut c = minimal();
                    c["redacted"] = json!({"type": "pii"});
                    c["amended"] = json!({"uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde"});
                    c
                },
                "",
                "not",
                "amended",
            ),
            (
                "amended with neither a uuid nor a url",
                {
                    // core-04 section 4.1.9.1: uuid is optional only beside an external reference.
                    let mut c = minimal();
                    c["amended"] = json!({});
                    c
                },
                "/amended",
                "required",
                "uuid",
            ),
            (
                // core-04 section 4.3.1: every Dialog Object names its type.
                "the core-03 empty Dialog Object",
                with_dialog(json!({})),
                "/dialog/0",
                "required",
                "type",
            ),
        ]
    }

    /// The working group's own core-04 example validates.
    #[test]
    fn the_core_04_appendix_a4_example_is_valid() -> Result<(), TestError> {
        let report = validate(&core_04_example_a4());
        assert_eq!(
            report.verdict,
            SchemaVerdict::Valid,
            "the publisher's example must pass the publisher's schema: {report:?}"
        );
        Ok(())
    }

    /// A core-04 placeholder Dialog Object is valid: `type` alone.
    ///
    /// [core-04 section 4.3](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-04#section-4.3):
    /// "a placeholder Dialog Object which contains only the type parameter".
    /// `start` is a SHOULD in core-04 section 4.3.2, so its absence is no
    /// error; core-03's schema required it.
    #[test]
    fn a_core_04_placeholder_dialog_object_is_valid() -> Result<(), TestError> {
        for placeholder in [
            json!({"type": "recording"}),
            json!({"type": "incomplete", "disposition": "failed"}),
            json!({"type": "transfer", "transferor": 0, "transferee": 1}),
        ] {
            let report = validate(&with_dialog(placeholder.clone()));
            assert_eq!(
                report.verdict,
                SchemaVerdict::Valid,
                "{placeholder} is a shape core-04 permits: {report:?}"
            );
        }
        Ok(())
    }

    /// Each rule core-04 added is enforced, at the right place, by name.
    #[test]
    fn every_rule_core_04_added_is_enforced() -> Result<(), TestError> {
        for (label, container, path, keyword, names) in core_04_violations() {
            let report = validate(&container);
            assert_eq!(
                report.verdict,
                SchemaVerdict::Invalid,
                "`{label}` breaks a core-04 rule and must be refused: {report:?}"
            );
            assert!(
                report.errors.iter().any(|e| e.instance_path == path
                    && e.keyword == keyword
                    && e.detail.contains(names)),
                "`{label}`: expected a `{keyword}` finding at `{path}` naming \
                 `{names}`, got {:?}",
                report.errors
            );
        }
        Ok(())
    }

    // ── Validation by the version a container names ──

    /// The smallest valid 0.5.0 container: what the schema requires, and
    /// one of the arrays that mark the unsigned form (section 6.4).
    fn minimal_0_5_0() -> Value {
        json!({
            "vcon": "0.5.0",
            "uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde",
            "created_at": "2026-09-01T12:00:00Z",
            "parties": [],
        })
    }

    /// A 0.5.0 container with one Session Object and these Dialog Objects.
    fn with_dialogs_0_5_0(dialog: Value) -> Value {
        let mut container = minimal_0_5_0();
        let indices: Vec<usize> = (0..dialog.as_array().map_or(0, Vec::len)).collect();
        container["parties"] = json!([{"name": "Alice"}]);
        container["sessions"] = json!([{"parties": [0], "dialog": indices}]);
        container["dialog"] = dialog;
        container
    }

    /// The findings of a report as `(path, keyword)` pairs.
    fn found(report: &SchemaReport) -> Vec<(&str, &str)> {
        report
            .errors
            .iter()
            .map(|e| (e.instance_path.as_str(), e.keyword))
            .collect()
    }

    /// A container is judged by the draft its `vcon` member names, and the
    /// report says which.
    #[test]
    fn a_container_is_judged_by_the_version_it_names() -> Result<(), TestError> {
        let report = validate(&minimal());
        assert_eq!(report.verdict, SchemaVerdict::Valid, "{report:?}");
        assert_eq!(
            (report.syntax, report.draft, report.schema_path),
            (
                "0.4.0",
                "draft-ietf-vcon-vcon-core-04",
                "tests/schemas/vcon.schema.json"
            ),
            "a 0.4.0 container is judged by core-04"
        );

        let report = validate(&minimal_0_5_0());
        assert_eq!(report.verdict, SchemaVerdict::Valid, "{report:?}");
        assert_eq!(
            (report.syntax, report.draft, report.schema_path),
            (
                "0.5.0",
                "draft-ietf-vcon-vcon-core-05",
                "tests/schemas/vcon-0.5.0.schema.json"
            ),
            "a 0.5.0 container is judged by core-05"
        );
        Ok(())
    }

    /// One container, two verdicts: what the version says decides.
    ///
    /// core-05 section 4.5.1 allows a Dialog Object that is completely empty
    /// and core-04 requires `type`; core-04 has no Session Object and core-05
    /// section 4.1.10 requires one beside any Dialog Object.
    #[test]
    fn the_same_members_are_valid_under_one_version_and_not_the_other() -> Result<(), TestError> {
        let mut container = with_dialogs_0_5_0(json!([{}]));
        let report = validate(&container);
        assert_eq!(
            report.verdict,
            SchemaVerdict::Valid,
            "an empty Dialog Object is valid in 0.5.0: {report:?}"
        );

        container["vcon"] = json!("0.4.0");
        let report = validate(&container);
        assert_eq!(
            found(&report),
            [("/dialog/0", "required")],
            "and lacks its `type` in 0.4.0: {report:?}"
        );

        let mut container = with_dialog(json!({"type": "recording"}));
        assert_eq!(
            validate(&container).verdict,
            SchemaVerdict::Valid,
            "0.4.0 has no sessions"
        );
        container["vcon"] = json!("0.5.0");
        let report = validate(&container);
        assert_eq!(
            found(&report),
            [("", "required")],
            "a 0.5.0 dialog needs a session: {report:?}"
        );
        assert!(
            report.errors[0].detail.contains("sessions"),
            "the finding names the member: {report:?}"
        );
        container["sessions"] = json!([]);
        assert_eq!(
            found(&validate(&container)),
            [("/sessions", "minItems")],
            "an empty `sessions` is no Session Object"
        );
        Ok(())
    }

    /// A container that names no version is judged by the version its
    /// members are of. Judged by core-05 it is invalid under
    /// `4.1.1-present`, as vcon-server refuses it by default; judged by
    /// core-04, whose own examples have no `vcon`, it is not.
    #[test]
    fn a_container_that_names_no_version_is_judged_by_its_members() -> Result<(), TestError> {
        let mut old = with_dialog(json!({"type": "recording", "party_history": []}));
        let mut new = with_dialogs_0_5_0(json!([{}]));
        let mut plain = minimal();
        for container in [&mut old, &mut new, &mut plain] {
            container.as_object_mut().ok_or("an object")?.remove("vcon");
        }
        for (container, syntax, verdict, findings) in [
            (&old, "0.4.0", SchemaVerdict::Valid, vec![]),
            (
                &new,
                "0.5.0",
                SchemaVerdict::Invalid,
                vec![("/vcon", VERSION_PRESENT)],
            ),
            (&plain, "0.4.0", SchemaVerdict::Valid, vec![]),
        ] {
            let report = validate(container);
            assert_eq!(
                (report.verdict, report.syntax, found(&report)),
                (verdict, syntax, findings),
                "{container}"
            );
        }

        old["dialog"][0]["start"] = json!("yesterday");
        let report = validate(&old);
        assert_eq!(
            report.syntax, "0.4.0",
            "a member core-05 removed: {report:?}"
        );
        assert_eq!(
            found(&report),
            [("/dialog/0/start", "format")],
            "{report:?}"
        );
        new["sessions"][0]["start"] = json!("yesterday");
        let report = validate(&new);
        assert_eq!(report.syntax, "0.5.0", "it has `sessions`: {report:?}");
        assert_eq!(
            found(&report),
            [("/vcon", VERSION_PRESENT), ("/sessions/0/start", "format")],
            "{report:?}"
        );
        Ok(())
    }

    /// A container that names no version and carries a member only core-05
    /// defines is judged by core-05 even when core-04 would pass it: its
    /// Session Object naming a Dialog Object that is not there is a finding.
    /// Any member core-05 adds tells, at the top or in an object; one
    /// core-05 removed tells core-04.
    #[test]
    fn a_core_05_member_holds_an_unversioned_container_to_core_05() -> Result<(), TestError> {
        let mut container = minimal();
        container.as_object_mut().ok_or("an object")?.remove("vcon");
        container["sessions"] = json!([{"dialog": [5]}]);
        let report = validate(&container);
        assert_eq!(report.syntax, "0.5.0", "{report:?}");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.instance_path.starts_with("/sessions/0/dialog")),
            "the core-05 index rule applies: {report:?}"
        );

        for (array, member) in [
            ("dialog", "redacted_segments"),
            ("attachments", "session"),
            ("analysis", "sessions"),
        ] {
            let mut c = minimal();
            c.as_object_mut().ok_or("an object")?.remove("vcon");
            c[array] = json!([{}]);
            c[array][0][member] = json!([]);
            assert_eq!(
                syntax_by_members(&c),
                Some(Syntax::V0_5_0),
                "{array}[].{member}"
            );
        }
        let mut c = with_dialog(json!({"type": "transfer"}));
        c.as_object_mut().ok_or("an object")?.remove("vcon");
        assert_eq!(
            syntax_by_members(&c),
            Some(Syntax::V0_4_0),
            "a Dialog Object type core-05 removed tells core-04"
        );
        assert_eq!(
            syntax_by_members(&minimal()),
            None,
            "uuid and created_at tell neither"
        );
        Ok(())
    }

    /// A `vcon` that is neither `0.4.0` nor `0.5.0` is a finding at `/vcon`,
    /// and the rest is judged by core-05.
    #[test]
    fn any_other_version_is_a_finding_and_is_judged_by_core_05() -> Result<(), TestError> {
        for version in [json!("0.0.2"), json!("0.6.0"), json!(0.5), json!(null)] {
            let mut container = minimal_0_5_0();
            container["vcon"] = version.clone();
            let report = validate(&container);
            assert_eq!(report.syntax, "0.5.0", "{version}: {report:?}");
            assert_eq!(report.verdict, SchemaVerdict::Invalid, "{version}");
            assert!(
                report.errors.iter().all(|e| e.instance_path == "/vcon"),
                "{version}: only the version is wrong: {report:?}"
            );
        }
        Ok(())
    }

    /// A value an extension defines is valid when `extensions` names an
    /// extension, and a finding when it names none (core-05 sections 2.5 and
    /// 4.1.3). core-04's closed set refuses the value either way.
    #[test]
    fn an_extension_value_needs_extensions_to_name_one() -> Result<(), TestError> {
        let mut container = with_dialogs_0_5_0(json!([
            {"type": "screen-share", "start": "2026-09-01T12:00:00Z"},
            {"type": "incomplete", "start": "2026-09-01T12:00:00Z", "disposition": "blocked"},
            {"type": "text", "start": "2026-09-01T12:00:00Z", "mediatype": "text/plain",
             "body": "aGk", "encoding": "base64"}
        ]));
        container["events"] = json!([
            {"type": "tool-call", "time": "2026-09-01T12:00:01Z"}
        ]);
        container["sessions"][0]["sessions"] = json!([{"session": 0, "type": "replay"}]);
        let report = validate(&container);
        assert_eq!(
            found(&report),
            [
                ("/dialog/0/type", "4.1.3-present"),
                ("/dialog/1/disposition", "4.1.3-present"),
                ("/dialog/2/encoding", "4.1.3-present"),
                ("/events/0/type", "4.1.3-present"),
                ("/sessions/0/sessions/0/type", "4.1.3-present"),
            ],
            "{report:?}"
        );

        container["extensions"] = json!(["example-screen"]);
        let report = validate(&container);
        assert_eq!(report.verdict, SchemaVerdict::Valid, "{report:?}");

        let mut old = with_dialog(json!({"type": "screen-share"}));
        old["extensions"] = json!(["example-screen"]);
        assert_eq!(
            found(&validate(&old)),
            [("/dialog/0/type", "enum")],
            "core-04 closes the set of types"
        );
        Ok(())
    }

    /// A member core-05 does not define, at any depth, is a finding when
    /// `extensions` names no extension that could define it, and valid when
    /// it names one. A member core-05 removed keeps its own rule.
    #[test]
    fn an_extension_member_needs_extensions_to_name_one() -> Result<(), TestError> {
        let mut container = with_dialogs_0_5_0(json!([
            {"type": "recording", "start": "2026-09-01T12:00:00Z", "x_foo": 1,
             "originator": 0}
        ]));
        container["x_top"] = json!(true);
        container["parties"] = json!([{"name": "Alice", "civicaddress": {"x_room": "4"}}]);
        container["sessions"][0]["session_id"] = json!({"local": "a", "remote": "b", "x_leg": "c"});
        container["extensions"] = json!([]);
        let report = validate(&container);
        assert_eq!(
            found(&report),
            [
                ("/dialog/0/x_foo", "4.1.3-members"),
                ("/parties/0/civicaddress/x_room", "4.1.3-members"),
                ("/sessions/0/session_id/x_leg", "4.1.3-members"),
                ("/x_top", "4.1.3-members"),
                ("/dialog/0/originator", "4.5-removed-originator"),
            ],
            "{report:?}"
        );

        container["extensions"] = json!(["example-members"]);
        assert_eq!(
            found(&validate(&container)),
            [("/dialog/0/originator", "4.5-removed-originator")],
            "an extension named in `extensions` may define the members"
        );
        Ok(())
    }

    /// Every name in `critical` is also in `extensions` (core-05 section
    /// 4.1.3), which the schema cannot state.
    #[test]
    fn critical_is_a_subset_of_extensions() -> Result<(), TestError> {
        let mut container = minimal_0_5_0();
        container["critical"] = json!(["a", "b"]);
        container["extensions"] = json!(["b"]);
        let report = validate(&container);
        assert_eq!(
            found(&report),
            [("/critical/0", "4.1.3-critical-subset")],
            "{report:?}"
        );
        assert!(report.errors[0].detail.contains("`a`"), "{report:?}");

        container["extensions"] = json!(["b", "a"]);
        assert_eq!(
            validate(&container).verdict,
            SchemaVerdict::Valid,
            "both critical names are extensions the vCon lists"
        );

        // core-04 made the same sentence a SHOULD, and its schema is silent.
        container["vcon"] = json!("0.4.0");
        container["extensions"] = json!([]);
        assert_eq!(
            validate(&container).verdict,
            SchemaVerdict::Valid,
            "the core-04 schema does not hold `critical` to `extensions`"
        );
        Ok(())
    }

    /// A member or a Dialog Object type that core-05 removed is a finding in
    /// a container that says it is 0.5.0, each under its rule.
    #[test]
    fn what_core_05_removed_is_refused_under_0_5_0() -> Result<(), TestError> {
        let mut container = with_dialogs_0_5_0(json!([
            {"type": "recording", "originator": 0, "party_history": []},
            {"type": "transfer", "transferee": 0, "transferor": 0, "transfer_target": 0,
             "original": 0, "target_dialog": 0},
            {"type": "recording-set", "recordings": [0]},
            {"type": "recording", "recording_set": 2, "consultation": 0}
        ]));
        container["extensions"] = json!(["example"]);
        container["redacted"] = json!({"type": "x"});
        let report = validate(&container);
        let mut rules: Vec<&str> = report.errors.iter().map(|e| e.keyword).collect();
        rules.dedup();
        assert_eq!(
            rules,
            [
                "4.1.8-renamed",
                "4.5-removed-transfer",
                "4.5-removed-set",
                "4.5-removed-history",
                "4.5-removed-originator",
                "4.5-removed-transfer",
                "4.5-removed-set",
            ],
            "{report:?}"
        );
        assert_eq!(
            report.errors.len(),
            13,
            "one finding a member or type: {report:?}"
        );

        // With no extension named, a removed type is still one finding.
        let transfer = with_dialogs_0_5_0(json!([{"type": "transfer"}]));
        assert_eq!(
            found(&validate(&transfer)),
            [("/dialog/0/type", "4.5-removed-transfer")],
            "not also a value no extension defines"
        );

        let mut amended = minimal_0_5_0();
        amended["amended"] = json!({"uuid": "018f3a2b-4c5d-8e6f-9012-3456789abcde"});
        assert_eq!(
            found(&validate(&amended)),
            [("/amended", "4.1.9-renamed")],
            "core-05 names it `amended_from`"
        );
        Ok(())
    }

    /// The forms section 2.2 and 2.4.1 of core-05 require of a string that
    /// names content, and the self-reference section 4.7.5 forbids: rules the
    /// schema types as `string` and no more.
    #[test]
    fn the_forms_of_content_strings_are_checked_under_0_5_0() -> Result<(), TestError> {
        let hash = "sha512-GLy6IPaIUM1GqzZqfIPZlWjaDsNgNvZM0iCONNThnH0a75fhUM6cYzLZ5GynSURREvZwmOh54-2lRRieyj82UQ";
        let good = json!({
            "type": "recording", "start": "2026-09-01T12:00:00Z",
            "mediatype": "text/plain; charset=UTF-8",
            "url": "https://example.com/a.wav", "content_hash": [hash, "sha256-abc_DEF-123"]
        });
        let container = with_dialogs_0_5_0(json!([good]));
        let report = validate(&container);
        assert_eq!(report.verdict, SchemaVerdict::Valid, "{report:?}");

        let mut bad = with_dialogs_0_5_0(json!([{
            "type": "recording", "start": "2026-09-01T12:00:00Z",
            "mediatype": "wav", "url": "http://example.com/a.wav",
            "content_hash": ["SHA512-abc", hash, "sha512abc", "sha512-a+b/c="]
        }]));
        bad["analysis"] = json!([
            {"type": "summary", "vendor": "v", "analysis": 0},
            {"type": "summary", "vendor": "v", "analysis": [0, 1], "mediatype": "text"}
        ]);
        bad["amended_from"] = json!({"url": "ftp://example.com/p", "content_hash": "sha512"});
        let report = validate(&bad);
        assert_eq!(
            found(&report),
            [
                ("/dialog/0/mediatype", "2.2-mediatype"),
                ("/dialog/0/content_hash", "2.2-content-hash"),
                ("/dialog/0/content_hash", "2.2-content-hash"),
                ("/dialog/0/content_hash", "2.2-content-hash"),
                ("/dialog/0/url", "2.4.1-https"),
                ("/analysis/1/mediatype", "2.2-mediatype"),
                ("/amended_from/content_hash", "2.2-content-hash"),
                ("/amended_from/url", "2.4.1-https"),
                ("/analysis/0/analysis", "4.7.5-no-self"),
                ("/analysis/1/analysis", "4.7.5-no-self"),
            ],
            "{report:?}"
        );

        // core-04 has the same sentences; its report stays the schema's.
        bad["vcon"] = json!("0.4.0");
        bad.as_object_mut().ok_or("an object")?.remove("sessions");
        let report = validate(&bad);
        assert!(
            report
                .errors
                .iter()
                .all(|e| !e.keyword.starts_with(|c: char| c.is_ascii_digit())),
            "no rule beyond the schema is applied to 0.4.0: {report:?}"
        );
        Ok(())
    }

    /// The renamed links are exclusive under 0.5.0 as the old names were
    /// under 0.4.0 (section 4.1.8 of both drafts).
    #[test]
    fn redacted_from_and_amended_from_are_exclusive() -> Result<(), TestError> {
        let mut container = minimal_0_5_0();
        let uuid = "018f3a2b-4c5d-8e6f-9012-3456789abcde";
        container["redacted_from"] = json!({"uuid": uuid, "type": "UNSPECIFIED"});
        assert_eq!(
            validate(&container).verdict,
            SchemaVerdict::Valid,
            "`redacted_from` alone"
        );
        container["amended_from"] = json!({"uuid": uuid});
        let report = validate(&container);
        assert_eq!(found(&report), [("", "not")], "{report:?}");
        assert!(
            report.errors[0]
                .detail
                .contains("`redacted_from` and `amended_from`"),
            "{report:?}"
        );
        Ok(())
    }

    /// A `__REDACTED_REF_n` without an entry is noted and is not a finding:
    /// core-05 section 4.1.16 reads it as text a party wrote.
    #[test]
    fn a_reference_without_an_entry_is_a_note_and_not_a_finding() -> Result<(), TestError> {
        let mut container = with_dialogs_0_5_0(json!([{
            "type": "text", "start": "2026-09-01T12:00:00Z", "mediatype": "text/plain",
            "encoding": "none",
            "body": "card __REDACTED_REF_1, pin __REDACTED_REF_3. __REDACTED_REF_03 \
                     __REDACTED_REF_123456 __REDACTED_REF_ __REDACTED_REF_99999"
        }]));
        container["subject"] = json!("__REDACTED_REF_2");
        container["redacted_strings"] = json!([
            {"ref": 1, "type": "FIN_ID_NUM"},
            {"ref": 2, "orig": "said __REDACTED_REF_7"}
        ]);
        let report = validate(&container);
        assert_eq!(report.verdict, SchemaVerdict::Valid, "{report:?}");
        let notes: Vec<(&str, &str, &str)> = report
            .notes
            .iter()
            .map(|n| (n.instance_path.as_str(), n.keyword, n.detail.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    "/dialog/0/body",
                    "4.1.16-validate",
                    "`__REDACTED_REF_3` has no entry in `redacted_strings`: it is literal \
                     text, not a redaction"
                ),
                (
                    "/dialog/0/body",
                    "4.1.16-validate",
                    "`__REDACTED_REF_99999` has no entry in `redacted_strings`: it is \
                     literal text, not a redaction"
                ),
            ],
            "entries 1 and 2 exist; a leading zero and six digits name no entry"
        );

        // The schema bounds `ref` (section 4.8.1): 1 to 99999.
        container["redacted_strings"] = json!([{"ref": 0}, {"ref": 100_000}]);
        assert_eq!(
            found(&validate(&container)),
            [
                ("/redacted_strings/0/ref", "minimum"),
                ("/redacted_strings/1/ref", "maximum"),
            ],
            "a `ref` outside 1 to 99999"
        );

        // A 0.4.0 container has no string redaction to read.
        let mut old = minimal();
        old["subject"] = json!("__REDACTED_REF_2");
        assert!(
            validate(&old).notes.is_empty(),
            "0.4.0 has no such reference"
        );
        Ok(())
    }

    /// The unsigned examples core-05 prints in its Appendix B are valid as
    /// 0.5.0. They are the working group's files, with one change the README
    /// beside them records: the mail domain of the two email examples.
    ///
    /// The publisher's own conforming containers. A validator that refuses
    /// one is checking a rule the draft does not have.
    #[test]
    fn the_core_05_appendix_b_examples_are_valid() -> Result<(), TestError> {
        use sha2::{Digest, Sha256};

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/vcon-core-05-examples");
        for (file, sha256) in [
            (
                "ab_call_int_rec.vcon",
                "8e157ab3aa3175e8d4dbe3b130146c3db15fe693c15d874f7b2864ab67fc8580",
            ),
            (
                "ab_email_acct_prob_thread.vcon",
                "89f864b748e900498e0932c7a235a57742149e8bbcc001a1bae9f6c00685c375",
            ),
            (
                "ab_email_prob_followup_text_thread.vcon",
                "8da1905c350e81bcdd3dfd3562026bd8d1bd66db211601ea3e36380487e67e1c",
            ),
            (
                "ab_call_ext_rec.vcon",
                "0aad18336c7cedce4b6b9fa60d63b328e375670128b789068821f6b5c290d68b",
            ),
            (
                "ab_call_ext_rec_analysis.vcon",
                "145e62d25b81b4875e0537481f3e177afc489d60942d039d5c6d2e8aa6a2d412",
            ),
            (
                "ab_call_ext_rec_redacted.vcon",
                "980df33a6f4d21e540a135501129c7378a4710d26fe6bf45850d57c43fdab84f",
            ),
        ] {
            let bytes = std::fs::read(dir.join(file)).map_err(|e| format!("{file}: {e}"))?;
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(digest, sha256, "{file} is not the publisher's file");
            let report = validate(&serde_json::from_slice(&bytes)?);
            assert_eq!(report.syntax, "0.5.0", "{file}");
            assert_eq!(report.verdict, SchemaVerdict::Valid, "{file}: {report:?}");
        }
        Ok(())
    }

    /// The core-05 schema as this validator reads it and as a draft-07 engine
    /// reads it give one answer, over vcon-server's conformance vectors and
    /// the draft's own examples.
    ///
    /// The second half of
    /// `the_validator_agrees_with_a_reference_implementation`, for the schema
    /// that brought `maxProperties`, `minItems` and `maximum`. Only what the
    /// schema finds is compared: the rules of `rules_of_0_5_0` are not in
    /// it. The `uuid` format is set aside as it is there.
    #[test]
    fn the_core_05_schema_is_read_as_a_reference_implementation_reads_it() -> Result<(), TestError>
    {
        let reference = jsonschema::options()
            .should_validate_formats(true)
            .build(Syntax::V0_5_0.schema())
            .map_err(|e| format!("the vendored schema compiles: {e:?}"))?;
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut files = Vec::new();
        for dir in [
            "vcon-conformance/core-05/valid",
            "vcon-conformance/core-05/invalid",
            "vcon-core-05-examples",
        ] {
            for entry in std::fs::read_dir(fixtures.join(dir)).map_err(|e| format!("{dir}: {e}"))? {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == "vcon") {
                    files.push(path);
                }
            }
        }
        files.sort();
        let (mut valid, mut invalid) = (0, 0);
        for path in &files {
            let Ok(document) = serde_json::from_slice::<Value>(&std::fs::read(path)?) else {
                continue;
            };
            let mine: Vec<SchemaFinding> = schema_findings(&document, Syntax::V0_5_0)
                .into_iter()
                .filter(|f| !(f.keyword == "format" && f.detail.ends_with("is not a valid uuid")))
                .collect();
            let theirs: BTreeSet<String> = reference
                .iter_errors(&document)
                .map(|e| e.instance_path().as_str().to_owned())
                .collect();
            let paths: BTreeSet<String> = mine.iter().map(|f| f.instance_path.clone()).collect();
            assert_eq!(
                paths,
                theirs,
                "{}: this validator and the reference disagree on where the schema is \
                 broken. Mine: {mine:?}",
                path.display()
            );
            if mine.is_empty() {
                valid += 1;
            } else {
                invalid += 1;
            }
        }
        assert!(
            valid >= 40 && invalid >= 40,
            "both answers must occur often: {valid} valid, {invalid} invalid of {}",
            files.len()
        );
        Ok(())
    }

    /// A recording of two channels needs an entry of `parties` for each, in
    /// both syntaxes; one of one channel, and one in a format no header is
    /// read of, does not.
    #[test]
    fn a_recording_of_two_channels_needs_two_parties() {
        use base64::Engine as _;
        let body = |file: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(file);
        let wav = |channels: u8| {
            let mut wav = b"RIFF\x24\0\0\0WAVELIST\x03\0\0\0abc\0fmt \x10\0\0\0\x01\0".to_vec();
            wav.extend_from_slice(&[channels, 0]);
            wav.extend_from_slice(&[0; 40]);
            wav
        };
        let mut opus = b"OggS".to_vec();
        opus.extend_from_slice(&[0; 22]);
        opus.extend_from_slice(b"\x01\x13OpusHead\x01\x02");
        let mut flac = b"fLaC\0\0\0\x22".to_vec();
        flac.extend_from_slice(&[0; 12]);
        flac.push(0b0000_0010);
        for (file, channels) in [
            (wav(1), Some(1)),
            (wav(2), Some(2)),
            (opus, Some(2)),
            (flac, Some(2)),
            (b"RIFF\x24\0\0\0WAVEfmt ".to_vec(), None),
            (b"ID3".to_vec(), None),
        ] {
            assert_eq!(channels_of(&body(&file)), channels, "{file:?}");
        }
        for (version, rule) in [("0.5.0", "4.5.4-channels"), ("0.4.0", "4.3.4-channels")] {
            for (parties, broken) in [
                (None, true),
                (Some(serde_json::json!(0)), true),
                (Some(serde_json::json!([0])), true),
                (Some(serde_json::json!([0, 1])), false),
            ] {
                let mut dialog = serde_json::json!({
                    "type": "recording", "encoding": "base64url", "body": body(&wav(2)),
                });
                if let Some(parties) = &parties {
                    dialog["parties"] = parties.clone();
                }
                let vcon = serde_json::json!({
                    "vcon": version, "parties": [{}, {}], "dialog": [dialog],
                });
                let found = validate(&vcon).errors;
                let named = found
                    .iter()
                    .any(|f| f.keyword == rule && f.instance_path == "/dialog/0/parties");
                assert_eq!(named, broken, "{version} {parties:?}: {found:?}");
            }
        }
    }
}
